//! Setting up the original's compiler for instruction matching: find it on this computer, install
//! a pinned download of it (with the person's OK), or ask the person for it with steps when it
//! can't be downloaded. What was chosen goes in `app/accuracy/toolchain.json` (`setup`), beside the
//! original's compiler it is checked against.

use super::build_tools::{workspace, write_checked};
use super::interaction_tools::inbox;
use crate::accuracy::{self, FoundCompiler, GotRecord, SetupRecord};
use crate::compilers::{self, Runs, Search};
use crate::inbox::{RequestKind, now_ms};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_evidence::{ErrorCode, ToolError};
use craft_anything_formats::binary::Arch;
use craft_anything_formats::toolchain::setup::{self, GetCompiler, Sameness, Which};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const LIST_TOOL: &str = "engines_compilers_list";
pub const INSTALL_TOOL: &str = "engines_compiler_install";
pub const ASK_TOOL: &str = "engines_compiler_ask";

const DEFAULT_SECONDS: u64 = 120;
const MAX_SECONDS: u64 = 600;
/// How long the person has to answer.
const MAX_WAIT: u64 = 30 * 60;
/// How long an installed or given compiler may take to say its version.
const VERSION_SECONDS: u64 = 30;

pub fn specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            id: LIST_TOOL,
            title: "Find compilers",
            summary: "Find the compilers on this computer and say which is the original's (instruction matching): looks in Craft Anything's engine store, folders given (a WSL folder as \\\\wsl.localhost\\<distribution>\\…), PATH, MSYS2, Visual Studio (through vswhere) and WSL, and asks each its version. Each is compared with the compiler wanted (family and version given, else the one app/accuracy/toolchain.json records for the original): same, other_version, unclear (its version is written another way, so only compiling with it can tell: native_compiler_probe) or other_family. When none is the same, says how to get it: a pinned download (engines_compiler_install, with your OK) or steps for the person (engines_compiler_ask). save records the best match as the build's compiler in toolchain.json; for a compiler the person stated (toolchain.json's confidence stated), the nearest other version of it is taken when nothing closer is here, as best effort. Runs each program found to read its version; installs nothing.",
            beginner: "Finds the compilers on this computer and which one built the original.",
            toolset: Toolset::Setup,
            effects: Effects::LAUNCHES_PROCESS.union(Effects::WRITES_FILESYSTEM),
            requires: Requires::Nothing,
            input_schema: schema_of::<ListParams>,
            run: engines_compilers_list,
        },
        ToolSpec {
            id: INSTALL_TOOL,
            title: "Install a compiler",
            summary: "Download and install a compiler the catalogue pins (engines_compilers_list names it: llvmmingw2315 is Clang 23.1.5) into Craft Anything's engine store. The download is checked against its published SHA-256 before anything is unpacked; sha256, when given, must be that pinned hash and never replaces it. The installed compiler is then asked its version, which must be the one the catalogue says. save records it as the build's compiler in app/accuracy/toolchain.json. Downloads and runs a compiler, so it needs your OK.",
            beginner: "Downloads and installs a compiler, checked against its published fingerprint.",
            toolset: Toolset::Setup,
            effects: Effects::ACCESSES_NETWORK.union(Effects::WRITES_FILESYSTEM).union(Effects::LAUNCHES_PROCESS).union(Effects::EXECUTES_FOREIGN_CODE),
            requires: Requires::Nothing,
            input_schema: schema_of::<InstallParams>,
            run: engines_compiler_install,
        },
        ToolSpec {
            id: ASK_TOOL,
            title: "Ask for a compiler",
            summary: "For a compiler that can't be downloaded for the person (licensed, no longer sold, vintage or built from source), ask them for it in the app with the catalogue's steps (where to get it, and to give back the folder that holds it), and wait up to wait_seconds for the folder. folder gives the answer directly instead (the CLI, or an agent the person told). The folder is then checked: the compiler's program must be in it, and it is asked its version and compared with the one wanted (family and version given, else toolchain.json's). save records it, with what was asked and the folder, in app/accuracy/toolchain.json; later searches look in that folder too.",
            beginner: "Asks you where a compiler is when it can't be downloaded for you.",
            toolset: Toolset::Setup,
            effects: Effects::LAUNCHES_PROCESS.union(Effects::WRITES_FILESYSTEM),
            requires: Requires::Nothing,
            input_schema: schema_of::<AskParams>,
            run: engines_compiler_ask,
        },
    ]
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListParams {
    /// The compiler family wanted (msvc, gcc, clang, codewarrior, ido, agbcc); toolchain.json's when left out, else every family.
    #[serde(default)]
    pub family: Option<String>,
    /// The version wanted (19.29.30139, 13.3.0); toolchain.json's when left out.
    #[serde(default)]
    pub version: Option<String>,
    /// More folders to look in (absolute).
    #[serde(default)]
    pub folders: Vec<String>,
    /// Also look in WSL (Windows only).
    #[serde(default = "yes")]
    pub wsl: bool,
    /// The time limit for the whole search (at most 600).
    #[serde(default = "default_seconds")]
    pub seconds: u64,
    /// Record the best match as the build's compiler in toolchain.json (while a build is running).
    #[serde(default)]
    pub save: bool,
    /// In a build of many modules, the module (its file name) whose toolchain.json this reads and
    /// saves (app/match/<module>/toolchain.json); the program's when left out.
    #[serde(default)]
    pub module: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InstallParams {
    /// The compiler's download id (llvmmingw2315).
    pub id: String,
    /// The SHA-256 expected; must be the pinned one.
    #[serde(default)]
    pub sha256: Option<String>,
    /// Record it as the build's compiler in toolchain.json (while a build is running).
    #[serde(default)]
    pub save: bool,
    /// In a build of many modules, the module (its file name) whose toolchain.json this reads and
    /// saves (app/match/<module>/toolchain.json); the program's when left out.
    #[serde(default)]
    pub module: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AskParams {
    /// The compiler family wanted; toolchain.json's when left out.
    #[serde(default)]
    pub family: Option<String>,
    /// The version wanted; toolchain.json's when left out.
    #[serde(default)]
    pub version: Option<String>,
    /// The folder that holds it, when the person already said (absolute; a WSL folder as \\wsl.localhost\<distribution>\…).
    #[serde(default)]
    pub folder: Option<String>,
    /// How long to wait for the person's answer (at most 1800).
    #[serde(default = "default_wait")]
    pub wait_seconds: u64,
    /// Record it in toolchain.json (while a build is running).
    #[serde(default)]
    pub save: bool,
    /// In a build of many modules, the module (its file name) whose toolchain.json this reads and
    /// saves (app/match/<module>/toolchain.json); the program's when left out.
    #[serde(default)]
    pub module: Option<String>,
}

fn yes() -> bool {
    true
}
fn default_seconds() -> u64 {
    DEFAULT_SECONDS
}
fn default_wait() -> u64 {
    MAX_WAIT
}

/// The compiler wanted: given, else the original's as toolchain.json records it.
struct Wanted {
    family: Option<String>,
    version: Option<String>,
    product: Option<String>,
    /// The processor the original's code is for, when toolchain.json says.
    processor: Option<String>,
    /// Where it came from, in words.
    from: String,
    /// It is the person's word (toolchain.json's stated compiler), so another version of the
    /// family is taken when no closer one is here: a best effort, not a refusal.
    stated: bool,
}

impl Wanted {
    fn which(&self) -> Option<Which<'_>> {
        Some(Which { family: self.family.as_deref()?, version: self.version.as_deref(), product: self.product.as_deref() })
    }

    fn shown(&self) -> String {
        match (&self.family, &self.version) {
            (Some(f), Some(v)) => format!("{f} {v}"),
            (Some(f), None) => format!("{f} (version unknown)"),
            _ => "any compiler".into(),
        }
    }
}

/// The project's toolchain.json, when a build is running and it has one.
fn record_of(ctx: &Ctx<'_>, module: Option<&str>) -> Option<accuracy::ToolchainRecord> {
    let ws = workspace(ctx).ok()?;
    accuracy::read_toolchain(&accuracy::toolchain_path(&ws.app_dir(), module).ok()?).ok()
}

fn wanted(ctx: &Ctx<'_>, family: &Option<String>, version: &Option<String>, module: Option<&str>) -> Result<Wanted, ToolError> {
    if let Some(f) = family {
        let f = f.trim().to_ascii_lowercase();
        if setup::program(&f).is_none() {
            return Err(ToolError::invalid(format!("{f:?} isn't a compiler family the catalogue can find: {}", setup::families().join(", "))));
        }
        let rec = record_of(ctx, module);
        let processor = rec.as_ref().and_then(|r| r.processor.clone());
        // The family given is the original's: its version comes from toolchain.json unless one
        // is given. The FDNY builder gave msvc alone, every compiler found came out unclear, and
        // save took Visual Studio 2022 (it names x86) over the original's 13.00.9466 in tools/.
        if let Some(c) = rec.and_then(|r| r.compiler).filter(|c| c.family == f) {
            return Ok(Wanted {
                stated: c.confidence == "stated",
                family: Some(f),
                version: version.clone().or(c.version),
                product: if version.is_some() { None } else { c.product },
                processor,
                from: "given, with toolchain.json's version (the original's)".into(),
            });
        }
        return Ok(Wanted { family: Some(f), version: version.clone(), product: None, processor, from: "given".into(), stated: false });
    }
    let rec = record_of(ctx, module);
    let processor = rec.as_ref().and_then(|r| r.processor.clone());
    Ok(match rec.and_then(|r| r.compiler) {
        Some(c) => Wanted {
            stated: c.confidence == "stated",
            family: Some(c.family),
            version: version.clone().or(c.version),
            product: c.product,
            processor,
            from: "toolchain.json (the original's)".into(),
        },
        None => Wanted {
            family: None,
            version: version.clone(),
            product: None,
            processor,
            from: "none given and no toolchain.json names one".into(),
            stated: false,
        },
    })
}

fn static_family(f: &str) -> Option<&'static str> {
    setup::families().into_iter().find(|x| *x == f)
}

fn sameness_word(s: Sameness) -> &'static str {
    match s {
        Sameness::Same => "same",
        Sameness::OtherVersion => "other_version",
        Sameness::Unclear => "unclear",
        Sameness::OtherFamily => "other_family",
    }
}

/// How well a compiler's target fits the original's processor: 0 it is that processor, 1 it
/// doesn't say (a native compiler), 2 another processor.
fn fit(f: &FoundCompiler, processor: Option<&str>) -> u8 {
    match (processor.and_then(Arch::from_name), compilers::target_processor(f.target.as_deref())) {
        (Some(a), Some(b)) if a == b => 0,
        (Some(_), Some(_)) => 2,
        _ => 1,
    }
}

/// Mark each found compiler against the one wanted; the best first: the same, then unclear ones
/// of the family, then (only for a compiler the person stated) another version of it; of those,
/// one for the original's processor before one that doesn't say, and never one for another
/// processor.
fn judge(found: &mut [FoundCompiler], want: &Wanted) -> Option<usize> {
    let w = want.which()?;
    for f in found.iter_mut() {
        let s = setup::same_compiler(w, Which { family: &f.family, version: f.version.as_deref(), product: f.product.as_deref() });
        f.sameness = Some(sameness_word(s).into());
    }
    let p = want.processor.as_deref();
    let pick = |word: &str| {
        found.iter().enumerate().filter(|(_, f)| f.sameness.as_deref() == Some(word) && fit(f, p) < 2).min_by_key(|(i, f)| (fit(f, p), *i)).map(|(i, _)| i)
    };
    pick("same").or_else(|| pick("unclear")).or_else(|| if want.stated { pick("other_version") } else { None })
}

/// How to get the compiler wanted, in the shape a result gives it.
fn ways(want: &Wanted) -> Vec<Value> {
    let Some(f) = &want.family else { return Vec::new() };
    setup::how_to_get(f, want.version.as_deref())
        .into_iter()
        .map(|g| {
            let mut v = serde_json::to_value(g).unwrap_or(Value::Null);
            if let (Some(id), Value::Object(m)) = (&g.download, &mut v) {
                if let Some(pin) = craft_anything_engines::compiler(id).and_then(|c| c.host_pin()) {
                    m.insert("url".into(), json!(pin.url));
                    m.insert("sha256".into(), json!(pin.sha256));
                    m.insert("next".into(), json!(format!("{INSTALL_TOOL} with id {id} (asks your OK)")));
                } else {
                    m.insert("unavailable".into(), json!(format!("no pinned download for {} ({})", std::env::consts::OS, std::env::consts::ARCH)));
                }
            } else if let Value::Object(m) = &mut v {
                m.insert("next".into(), json!(format!("{ASK_TOOL} (asks the person, with these steps)")));
            }
            v
        })
        .collect()
}

/// Change toolchain.json's setup: it must already be there, as the setup is checked against the
/// original's compiler it records.
fn save_setup(ctx: &mut Ctx<'_>, module: Option<&str>, change: impl FnOnce(&mut SetupRecord)) -> Result<String, ToolError> {
    let ws = workspace(ctx)?;
    let rel = accuracy::toolchain_rel(module).map_err(ToolError::invalid)?;
    let path = ws.app_dir().join(&rel);
    let mut rec = accuracy::read_toolchain(&path).map_err(|why| {
        ToolError::new(ErrorCode::FeatureMissing, format!("The setup is recorded in toolchain.json beside the original's compiler, and {why}."))
            .with_remediation("Run native_toolchain_identify with save first.")
    })?;
    let mut setup = rec.setup.take().unwrap_or_default();
    change(&mut setup);
    rec.setup = Some(setup);
    let text = serde_json::to_string_pretty(&rec).map_err(|e| ToolError::internal(e.to_string()))?;
    write_checked(ctx, &path, &text)?;
    Ok(format!("app/{rel}"))
}

fn cancel_of(ctx: &Ctx<'_>) -> craft_anything_platform::process::Cancel {
    let c = ctx.cancel.clone();
    Arc::new(move || c.is_cancelled())
}

fn shown(f: &FoundCompiler) -> String {
    let mut s = format!("{} {}", f.family, f.version.as_deref().unwrap_or("(version not said)"));
    if let Some(p) = &f.product {
        s.push_str(&format!(" ({p})"));
    }
    s.push_str(&format!(" at {}", f.program));
    if f.runs_in != "host" {
        s.push_str(&format!(" in {}", f.runs_in.replace("wsl:", "WSL ")));
    }
    s
}

fn engines_compilers_list(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ListParams = parse_params(params)?;
    if p.seconds == 0 || p.seconds > MAX_SECONDS {
        return Err(ToolError::invalid(format!("seconds can be 1 to {MAX_SECONDS}")));
    }
    let want = wanted(ctx, &p.family, &p.version, p.module.as_deref())?;
    let mut folders: Vec<PathBuf> = p.folders.iter().map(PathBuf::from).collect();
    if let Some(f) = folders.iter().find(|f| !f.is_absolute() && compilers::wsl_folder(f).is_none()) {
        return Err(ToolError::invalid(format!("{} isn't an absolute folder", f.display())));
    }
    // The folder the person gave before.
    if let Some(given) = record_of(ctx, p.module.as_deref()).and_then(|r| r.setup).and_then(|s| s.got).and_then(|g| g.folder) {
        folders.push(PathBuf::from(given));
    }
    // The project's own tools folder, where the person keeps the original's toolchain (FDNY's
    // Visual C++ .NET 2002 in tools\VisualStudioNET2002 wasn't found without it).
    if let Some(tools) = workspace(ctx).ok().and_then(|ws| ws.tools_dir()).filter(|t| t.is_dir() && !folders.contains(t)) {
        folders.push(tools);
    }
    let store = ctx.session.settings.engine_store_dir();
    ctx.report(None, format!("Looking for {}", want.shown()));
    let search = Search {
        families: want.family.iter().cloned().collect(),
        folders,
        wsl: p.wsl,
        only_folders: false,
        store: &store,
        deadline: Instant::now() + Duration::from_secs(p.seconds),
        cancel: cancel_of(ctx),
    };
    let mut findings = compilers::find(&search);
    ctx.cancel.check()?;
    let best = judge(&mut findings.found, &want);
    let ways = if best.is_some_and(|b| findings.found[b].sameness.as_deref() == Some("same")) { Vec::new() } else { ways(&want) };
    let summary = match best.map(|b| &findings.found[b]) {
        Some(f) if f.sameness.as_deref() == Some("same") => format!("{} is {}, the compiler wanted ({}).", shown(f), want.shown(), want.from),
        Some(f) if f.sameness.as_deref() == Some("other_version") => format!(
            "None is {}; {} is the nearest, another version of it, taken as best effort because the original's compiler is the person's word.",
            want.shown(),
            shown(f)
        ),
        Some(f) => format!(
            "None says it is {} in the same terms; {} may be: its version is written another way, so only compiling with it can tell (native_compiler_probe).",
            want.shown(),
            shown(f)
        ),
        None if want.family.is_none() => format!("Found {} compilers; no compiler was wanted to compare them with.", findings.found.len()),
        None if findings.found.iter().any(|f| f.sameness.as_deref() == Some("same")) => format!(
            "{} is here, but only for another processor than the original's ({}). {}",
            want.shown(),
            want.processor.as_deref().unwrap_or("unknown"),
            if ways.is_empty() { "The catalogue has no way to get it.".to_string() } else { "How to get it is listed.".to_string() }
        ),
        None => format!(
            "None of the {} compilers found is {}. {}",
            findings.found.len(),
            want.shown(),
            if ways.is_empty() { "The catalogue has no way to get it.".to_string() } else { "How to get it is listed.".to_string() }
        ),
    };
    let mut result = json!({
        "wanted": {"family": want.family, "version": want.version, "product": want.product, "from": want.from},
        "found": findings.found,
        "best": best,
        "how_to_get": ways,
        "looked_in": findings.looked,
        "notes": findings.notes,
        "summary": summary,
    });
    if p.save {
        let Some(b) = best else {
            return Err(ToolError::new(ErrorCode::NotFound, format!("{summary} Nothing was recorded.")));
        };
        let chosen = findings.found[b].clone();
        let saved = save_setup(ctx, p.module.as_deref(), |s| s.compiler = Some(chosen))?;
        result["saved"] = json!(saved);
    }
    Ok(ToolOutput::Value(result))
}

fn engines_compiler_install(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: InstallParams = parse_params(params)?;
    let id = p.id.trim().to_ascii_lowercase();
    let entry = craft_anything_engines::compiler(&id).ok_or_else(|| {
        let known: Vec<&str> = craft_anything_engines::COMPILERS.iter().map(|c| c.id).collect();
        ToolError::invalid(format!("{id:?} isn't a compiler download; the catalogue pins {}", known.join(", ")))
    })?;
    let get: &GetCompiler = craft_anything_formats::toolchain::catalogue()
        .map_err(ToolError::internal)?
        .get
        .iter()
        .find(|g| g.download.as_deref() == Some(entry.id))
        .ok_or_else(|| ToolError::internal(format!("the catalogue names no compiler for the download {id}")))?;
    let pin = entry.host_pin().ok_or_else(|| {
        ToolError::new(ErrorCode::NotSupported, format!("{} has no pinned download for {} ({}).", entry.name, std::env::consts::OS, std::env::consts::ARCH))
    })?;
    if let Some(w) = &p.sha256 {
        let w = w.trim().to_ascii_lowercase();
        if w != pin.sha256 {
            return Err(ToolError::invalid(format!("That sha256 isn't the pinned hash for {id}, so nothing was downloaded."))
                .with_remediation("Leave sha256 out: the pinned hash is always checked.")
                .with_details(json!({"url": pin.url, "pinned": pin.sha256, "given": w})));
        }
    }
    let store = ctx.session.settings.engine_store_dir();
    let report = |m: &str| ctx.report(None, m.to_string());
    let done = craft_anything_engines::install::install_compiler(&id, &store, Some(cancel_of(ctx)), &report)?;
    let program = done.located.clone().ok_or_else(|| {
        ToolError::new(ErrorCode::EngineMissing, format!("{} was unpacked into {}, but its program isn't there.", entry.name, done.install_dir.display()))
    })?;
    let family = static_family(&get.family).ok_or_else(|| ToolError::internal(format!("{} isn't a family the catalogue finds", get.family)))?;
    let mut found = compilers::version_of(family, &program.display().to_string(), Runs::Host, "store", Duration::from_secs(VERSION_SECONDS), &cancel_of(ctx));
    let expected = Wanted {
        family: Some(get.family.clone()),
        version: get.versions.first().cloned(),
        product: None,
        processor: None,
        from: "the catalogue".into(),
        stated: false,
    };
    judge(std::slice::from_mut(&mut found), &expected);
    if found.sameness.as_deref() != Some("same") {
        return Err(ToolError::new(
            ErrorCode::GarbledOutput,
            format!(
                "{} was installed into {}, but it says it is {}, not the {} the catalogue pins.",
                entry.name,
                done.install_dir.display(),
                shown(&found),
                expected.shown()
            ),
        )
        .with_details(json!({"installed": done.install_dir, "banner": found.banner})));
    }
    let mut result = json!({
        "installed": entry.name,
        "id": id,
        "path": done.install_dir,
        "url": done.url,
        "sha256": done.sha256,
        "sha256_checked": true,
        "bytes": done.bytes,
        "files": done.files_written,
        "compiler": found,
        "summary": format!("Installed {} ({} files, checked against SHA-256 {}); it says it is {}.", entry.name, done.files_written, done.sha256, shown(&found)),
    });
    if p.save {
        let got = GotRecord {
            how: "download".into(),
            name: get.name.clone(),
            url: Some(done.url.clone()),
            sha256: Some(done.sha256.clone()),
            asked: None,
            folder: None,
            at_ms: now_ms(),
        };
        let saved = save_setup(ctx, p.module.as_deref(), |s| {
            s.compiler = Some(found);
            s.got = Some(got);
        })?;
        result["saved"] = json!(saved);
    }
    Ok(ToolOutput::Value(result))
}

/// What the person is asked: the compiler wanted, why it can't be downloaded for them, the steps,
/// and what to give back.
fn question_for(want: &Wanted, g: &GetCompiler) -> (String, String) {
    // The release when the tells name it (Visual C++ 4.2, CodeWarrior for GameCube 1.2.5), with the
    // version as the original carries it.
    let title = format!(
        "Instruction matching needs {}: where is it on this computer?",
        match (&want.product, &want.version) {
            (Some(p), Some(v)) => format!("{p} (version {v} in the original)"),
            (Some(p), None) => p.clone(),
            (None, Some(v)) => format!("{} {v}", g.name),
            (None, None) => g.name.clone(),
        }
    );
    let mut detail = String::new();
    if let Some(w) = &g.why {
        detail.push_str(&format!("It can't be downloaded for you: {w}.\n\n"));
    }
    if let Some(s) = &g.steps {
        detail.push_str(s);
    }
    if let Some(w) = &g.r#where {
        detail.push_str(&format!("\n\nMore: {w}"));
    }
    detail.push_str("\n\nType the folder's full path as your answer.");
    (title, detail)
}

/// The person's choice when they can't get it.
const CANT: &str = "I can't get it";

fn engines_compiler_ask(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: AskParams = parse_params(params)?;
    if p.wait_seconds == 0 || p.wait_seconds > MAX_WAIT {
        return Err(ToolError::invalid(format!("wait_seconds can be 1 to {MAX_WAIT}")));
    }
    let want = wanted(ctx, &p.family, &p.version, p.module.as_deref())?;
    let Some(family) = want.family.as_deref().and_then(static_family) else {
        return Err(ToolError::invalid("say which compiler: family (and version), or run native_toolchain_identify with save first"));
    };
    let g = setup::how_to_get(family, want.version.as_deref())
        .into_iter()
        .find(|g| g.how == "steps")
        .ok_or_else(|| ToolError::internal(format!("the catalogue has no steps for {family}")))?;
    let (title, detail) = question_for(&want, g);

    // The folder: given, or the person's answer.
    let (folder, asked) = match p.folder.as_deref().map(str::trim).filter(|f| !f.is_empty()) {
        Some(f) => (f.to_string(), None),
        None => {
            let Some(inbox) = inbox(ctx) else {
                return Err(ToolError::new(
                    ErrorCode::FeatureMissing,
                    format!("There's nobody to ask here, and {} can't be downloaded for the person.", g.name),
                )
                .with_remediation(format!("{} Then give its folder as folder.", g.steps.clone().unwrap_or_default()))
                .with_details(json!({"question": title, "steps": detail})));
            };
            let id = inbox.post(RequestKind::Question, &title, &detail, vec![CANT.into()], true, None)?;
            ctx.report(None, "Waiting for the folder…");
            let cancel = ctx.cancel.clone();
            match inbox.wait(&id, Duration::from_secs(p.wait_seconds), &|| cancel.is_cancelled()) {
                None => {
                    ctx.cancel.check()?;
                    return Ok(ToolOutput::Value(json!({
                        "answered": false, "question": title, "steps": detail,
                        "summary": format!("No answer came in {} s, so {} isn't set up.", p.wait_seconds, g.name),
                    })));
                }
                Some(a) if a.choice.as_deref() == Some(CANT) && a.text.as_deref().is_none_or(|t| t.trim().is_empty()) => {
                    return Ok(ToolOutput::Value(json!({
                        "answered": true, "can_get": false, "question": title,
                        "summary": format!("The person can't get {}, so it isn't set up; instruction matching can't build with the original's compiler.", g.name),
                    })));
                }
                Some(a) => (a.text.unwrap_or_default().trim().trim_matches('"').to_string(), Some(title.clone())),
            }
        }
    };
    let path = PathBuf::from(&folder);
    if !(path.is_absolute() || compilers::wsl_folder(&path).is_some()) || !path.is_dir() {
        return Err(ToolError::invalid(format!("{folder:?} isn't a folder on this computer (give its full path)")).with_details(json!({"question": asked})));
    }
    let store = ctx.session.settings.engine_store_dir();
    let search = Search {
        families: vec![family.to_string()],
        folders: vec![path],
        wsl: false,
        only_folders: true,
        store: &store,
        deadline: Instant::now() + Duration::from_secs(VERSION_SECONDS * 4),
        cancel: cancel_of(ctx),
    };
    let mut findings = compilers::find(&search);
    ctx.cancel.check()?;
    if findings.found.is_empty() {
        return Err(ToolError::new(
            ErrorCode::NotFound,
            format!("{folder} holds no {} program ({}).", g.name, setup::program(family).map(|p| p.names.join(", ")).unwrap_or_default()),
        )
        .with_details(json!({"question": asked, "notes": findings.notes})));
    }
    let best = judge(&mut findings.found, &want).unwrap_or(0);
    let chosen = findings.found[best].clone();
    let summary = match chosen.sameness.as_deref() {
        Some("same") => format!("{} is {}.", shown(&chosen), want.shown()),
        Some("other_version") => format!("{} is another version than {}.", shown(&chosen), want.shown()),
        _ => format!("{}: whether it is {} only compiling with it can tell (native_compiler_probe).", shown(&chosen), want.shown()),
    };
    let mut result = json!({"folder": folder, "asked": asked, "found": findings.found, "chosen": chosen, "summary": summary});
    if p.save {
        if chosen.sameness.as_deref() == Some("other_version") && !want.stated {
            return Err(ToolError::new(ErrorCode::NotFound, format!("{summary} Nothing was recorded.")));
        }
        let got = GotRecord {
            how: "steps".into(),
            name: g.name.clone(),
            url: None,
            sha256: None,
            asked: asked.map(|_| detail.clone()),
            folder: Some(folder.clone()),
            at_ms: now_ms(),
        };
        let saved = save_setup(ctx, p.module.as_deref(), |s| {
            s.compiler = Some(chosen);
            s.got = Some(got);
        })?;
        result["saved"] = json!(saved);
    }
    Ok(ToolOutput::Value(result))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A family given alone is the original's when toolchain.json says so: its version is wanted,
    /// so the original's compiler counts as the same, not as one of many unclear ones (FDNY's
    /// builder gave msvc, and save took Visual Studio 2022 over Visual C++ 13.00.9466).
    #[test]
    fn a_family_given_alone_wants_the_originals_version() {
        let dir = crate::testing::temp_dir();
        let ws = crate::workspace::Workspace::create(&dir, "rom", "r", crate::workspace::TargetRef::None).unwrap();
        let e = crate::Engine::new(crate::testing::session());
        e.session().ext.insert(std::sync::Arc::new(crate::inbox::InboxDir(ws.inbox_dir())));
        let tc = ws.app_dir().join(accuracy::DIR);
        std::fs::create_dir_all(&tc).unwrap();
        let compiler = json!({"family": "msvc", "name": "Microsoft Visual C++", "version": "13.00.9466", "product": "Visual Studio .NET 2002", "confidence": "high", "because": []});
        std::fs::write(
            tc.join(accuracy::TOOLCHAIN),
            json!({"version": 3, "original": "game.exe", "sha256": "", "compiler": compiler, "tells": []}).to_string(),
        )
        .unwrap();
        let list = |p: Value| e.call(LIST_TOOL, p, crate::CallOptions::new(crate::Caller::Agent)).unwrap_or_else(|e| panic!("{e:?}")).to_json();
        let summary = |v: &Value| v["result"]["summary"].as_str().unwrap_or_default().to_string();
        let alone = list(json!({"family": "msvc", "seconds": 1, "folders": [dir.display().to_string()]}));
        assert!(summary(&alone).contains("13.00.9466"), "{alone}");
        // A version given is the one wanted.
        let given = list(json!({"family": "msvc", "version": "19.38", "seconds": 1, "folders": [dir.display().to_string()]}));
        assert!(summary(&given).contains("19.38") && !summary(&given).contains("13.00.9466"), "{given}");
    }

    /// The question says why it can't be downloaded, the steps, and what to give back.
    #[test]
    fn the_question_has_the_steps_and_asks_for_the_folder() {
        let want = Wanted { family: Some("msvc".into()), version: Some("4.20".into()), product: None, processor: None, from: String::new(), stated: false };
        let g = setup::how_to_get("msvc", Some("4.20"))[0];
        let (title, detail) = question_for(&want, g);
        assert!(title.contains("4.20"));
        assert!(detail.contains(g.why.as_deref().unwrap()) && detail.contains(g.steps.as_deref().unwrap()) && detail.contains("folder"));
    }

    /// A found compiler of the same version is chosen over an unclear one found first; with
    /// none, an unclear one of the family; another version only for a stated compiler.
    #[test]
    fn the_best_is_the_same_then_an_unclear_one_then_only_for_a_stated_one_another_version() {
        let f = |version: Option<&str>| FoundCompiler {
            family: "gcc".into(),
            program: "gcc".into(),
            runs_in: "host".into(),
            found_by: "path".into(),
            target: None,
            version: version.map(String::from),
            product: None,
            banner: String::new(),
            sameness: None,
        };
        let want = Wanted { family: Some("gcc".into()), version: Some("13.3.0".into()), product: None, processor: None, from: String::new(), stated: false };
        let mut found = vec![f(Some("12.4.0")), f(None), f(Some("13.3.0"))];
        assert_eq!(judge(&mut found, &want), Some(2));
        let mut found = vec![f(Some("12.4.0")), f(None)];
        assert_eq!(judge(&mut found, &want), Some(1));
        let mut found = vec![f(Some("12.4.0"))];
        assert_eq!(judge(&mut found, &want), None);
        assert_eq!(found[0].sameness.as_deref(), Some("other_version"));
        // A compiler the person stated takes the nearest it can get: another version, as best
        // effort; still never another processor's.
        let stated = Wanted { stated: true, processor: Some("mips".into()), ..want };
        assert_eq!(judge(&mut found, &stated), Some(0));
        let mut cross = vec![FoundCompiler { target: Some("x86_64-linux-gnu".into()), ..f(Some("12.4.0")) }];
        assert_eq!(judge(&mut cross, &stated), None);
    }

    /// Of compilers of the version wanted, one for the original's processor is chosen over one
    /// found first for another (a cross compiler, Microsoft's x86 cl for an x64 original), then
    /// one that doesn't say; one only for another processor never.
    #[test]
    fn the_best_targets_the_originals_processor() {
        let f = |target: Option<&str>| FoundCompiler {
            family: "gcc".into(),
            program: "gcc".into(),
            runs_in: "host".into(),
            found_by: "wsl".into(),
            target: target.map(String::from),
            version: Some("13.3.0".into()),
            product: None,
            banner: String::new(),
            sameness: None,
        };
        let want = Wanted {
            family: Some("gcc".into()),
            version: Some("13.3.0".into()),
            product: None,
            processor: Some("x86_64".into()),
            from: String::new(),
            stated: false,
        };
        let mut found = vec![f(Some("aarch64-linux-gnu")), f(None), f(Some("x86_64-linux-gnu"))];
        assert_eq!(judge(&mut found, &want), Some(2));
        let mut found = vec![f(Some("aarch64-linux-gnu")), f(None)];
        assert_eq!(judge(&mut found, &want), Some(1));
        let mut found = vec![f(Some("aarch64-linux-gnu")), f(Some("mipsel-linux-gnu"))];
        assert_eq!(judge(&mut found, &want), None);
        let mips = Wanted { processor: Some("mips".into()), ..want };
        let mut found = vec![f(Some("mipsel-linux-gnu")), f(Some("mips-linux-gnu"))];
        assert_eq!(judge(&mut found, &mips), Some(1));
        let msvc = |t: &str| FoundCompiler { family: "msvc".into(), version: Some("19.29.30139".into()), target: Some(t.into()), ..f(None) };
        let x64 = Wanted {
            family: Some("msvc".into()),
            version: Some("19.29.30139".into()),
            product: None,
            processor: Some("x86_64".into()),
            from: String::new(),
            stated: false,
        };
        let mut found = vec![msvc("x86"), msvc("x64")];
        assert_eq!(judge(&mut found, &x64), Some(1));
    }
}

//! A target's modules for instruction matching (step 9): every program and library in its
//! folder with what it imports and exports, whose it is (the program's own, the toolchain's
//! runtime, a third party's, or unclear and to be asked), and the order to rebuild them in,
//! dependencies first. With `save` it writes `app/match/modules.json` and, for each of the
//! program's own libraries, `app/match/<module>/exports.def`, so a rebuild keeps its exports'
//! names and ordinals and its dependents can link against an import library made from it.

use super::build_tools::{workspace, write_checked};
use super::native_common::spec;
use crate::accuracy;
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use crate::workspace::TargetRef;
use craft_anything_evidence::{Confidence, Coverage, CoverageStatus, Limitation, ToolError};
use craft_anything_formats::toolchain::entry;
use craft_anything_formats::{binary, pe};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// The tool's id.
pub const INVENTORY_TOOL: &str = "native_modules_inventory";
/// Where the inventory is kept, under `app/match`.
pub const MODULES: &str = "modules.json";
/// A module's export definitions, in its own folder under `app/match`.
pub const EXPORTS_DEF: &str = "exports.def";
/// `modules.json`'s version.
pub const MODULES_VERSION: u32 = 1;
/// A module the person left out of matching (the project's `match_exclude`).
pub const EXCLUDED: &str = "excluded";
/// Most files looked at, and most modules kept.
const MAX_FILES: usize = 20_000;
const DEFAULT_MODULES: usize = 500;
const MAX_MODULES: usize = 5_000;
/// Folders deep the search goes below the target's folder.
const MAX_DEPTH: usize = 6;
/// Largest module read.
const MAX_FILE: u64 = 1 << 30;
/// Most exports written to one module's definitions.
const MAX_EXPORTS: usize = 65_535;

pub fn specs() -> Vec<ToolSpec> {
    vec![spec(
        INVENTORY_TOOL,
        "List a target's modules",
        "List every program and library of a target for instruction matching: each module (an .exe, .dll, .ocx, .sys, .so, .dylib, a .NET assembly, a jar, a dex) in the target's folder (folder, or the open project's target's folder), with its format, the code it carries, the libraries it imports and the names and ordinals it exports, and whose it is: own (the program's), runtime (a toolchain's runtime the catalogue names, such as MSVBVM60.DLL or VCRUNTIME140.dll), third_party (its version information names another company than the main program's) or unclear (nothing tells; ask the person with core_person_ask, then give their answers as owners), or excluded (the person left it out of matching with project_match_set; it is never rebuilt or scored). Libraries a module imports that aren't in the folder are listed as outside (the system's, or not shipped). order lists the program's own modules dependencies first, which is the order to rebuild them in. save writes app/match/modules.json and, for each own library, app/match/<module>/exports.def (LIBRARY, each export's name and ordinal, NONAME for one exported by ordinal only, forwarders kept), from which `lib /def:exports.def /out:<name>.lib` makes the import library its dependents link against. Reads files only.",
        "List the target's programs and libraries, whose each one is, and the order to rebuild them in.",
        Toolset::Native,
        Effects::NATIVE_EVIDENCE.union(Effects::WRITES_FILESYSTEM),
        Requires::Nothing,
        schema_of::<Params>,
        native_modules_inventory,
    )]
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Params {
    /// The folder holding the target's modules (absolute); the open project's target's folder when left out.
    #[serde(default)]
    pub folder: Option<String>,
    /// The main program's file name; the project's target when it is a file, else the folder's only program.
    #[serde(default)]
    pub main: Option<String>,
    /// The person's answers: a module's file name and own, runtime or third_party.
    #[serde(default)]
    pub owners: BTreeMap<String, String>,
    /// At most this many modules are listed (at most 5000).
    #[serde(default = "default_modules")]
    pub max_modules: usize,
    /// Write app/match/modules.json and each own library's exports.def (while a build is running).
    #[serde(default)]
    pub save: bool,
}

fn default_modules() -> usize {
    DEFAULT_MODULES
}

/// One export, as a module's definitions keep it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportRow {
    pub ordinal: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forwarder: Option<String>,
}

/// One module of the target.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Module {
    /// Its file name, which names its folder under app/match.
    pub name: String,
    /// Its path relative to the target's folder.
    pub path: String,
    pub sha256: String,
    pub size: u64,
    /// pe, elf, macho; or the bytecode's container (class, jar, dex).
    pub format: String,
    /// executable, shared-library, …
    pub kind: String,
    /// native, cil, jvm, dex or vb_pcode.
    pub code: String,
    /// The compiler family the file itself names (a .NET assembly, a VB program), when it does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    /// own, runtime, third_party, unclear or excluded (the person left it out of matching).
    pub owner: String,
    pub because: String,
    /// The libraries it imports, as it names them.
    pub imports: Vec<String>,
    /// The modules of this target it imports (by file name).
    pub depends_on: Vec<String>,
    pub exports: Vec<ExportRow>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub exports_truncated: bool,
    /// Its version information's company, when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub company: Option<String>,
}

/// `app/match/modules.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Inventory {
    pub version: u32,
    pub folder: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub main: Option<String>,
    pub modules: Vec<Module>,
    /// The program's own modules, dependencies first.
    pub order: Vec<String>,
    /// Libraries imported that aren't in the folder.
    pub outside: Vec<String>,
    /// Own modules that import each other in a loop (rebuilt in name order).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cycles: Vec<String>,
}

impl Inventory {
    /// The modules in scope for matching: the program's own, in rebuild order.
    pub fn own(&self) -> Vec<&Module> {
        self.order.iter().filter_map(|n| self.modules.iter().find(|m| m.name == *n)).collect()
    }

    /// [`Self::own`] without the modules the person excluded (the project's `match_exclude`),
    /// so a list saved before an exclusion still leaves it out.
    pub fn own_except(&self, exclude: &[String]) -> Vec<&Module> {
        self.own().into_iter().filter(|m| !crate::workspace::match_excluded(exclude, &m.name)).collect()
    }
}

/// Read `app/match/modules.json` under the app folder; `None` when there is none.
pub fn read_inventory(app: &Path) -> Option<Inventory> {
    let path = app.join(accuracy::MATCH_DIR).join(MODULES);
    let bytes = std::fs::read(path).ok()?;
    serde_json::from_slice::<Inventory>(&bytes).ok().filter(|i| i.version <= MODULES_VERSION)
}

/// Whether a file name looks like a module (its contents decide).
fn module_like(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    const EXT: &[&str] = &[".exe", ".dll", ".ocx", ".sys", ".drv", ".cpl", ".scr", ".so", ".dylib", ".jar", ".dex", ".bpl", ".efi"];
    EXT.iter().any(|e| lower.ends_with(e)) || lower.contains(".so.") || !lower.contains('.')
}

fn walk(root: &Path, out: &mut Vec<PathBuf>) {
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            if out.len() >= MAX_FILES {
                return;
            }
            let Ok(ft) = e.file_type() else { continue };
            let path = e.path();
            if ft.is_dir() && depth < MAX_DEPTH {
                stack.push((path, depth + 1));
            } else if ft.is_file() && module_like(&e.file_name().to_string_lossy()) {
                out.push(path);
            }
        }
    }
}

/// What one file is, when it is a module: its format, kind, code, imports and exports (whose it
/// is and what of the target it imports are filled in later).
fn read_module(data: &[u8], name: String, path: String) -> Option<Module> {
    let module = |format: &str, kind: String, code: String, family: Option<String>| Module {
        name: name.clone(),
        path: path.clone(),
        sha256: craft_anything_evidence::sha256_hex(data),
        size: data.len() as u64,
        format: format.into(),
        kind,
        code,
        family,
        owner: String::new(),
        because: String::new(),
        imports: Vec::new(),
        depends_on: Vec::new(),
        exports: Vec::new(),
        exports_truncated: false,
        company: None,
    };
    let told = entry::code_of(data);
    if let Some((code, family)) = told
        && code != entry::Code::Native
        && code != entry::Code::VbPcode
        && code != entry::Code::Cil
    {
        // A class file, jar or dex: no imports or exports by name.
        let format = match code {
            entry::Code::Dex => "dex",
            _ if data.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE]) => "class",
            _ => "jar",
        };
        return Some(module(format, "library".into(), code_name(code), Some(family.to_string())));
    }
    let b = binary::parse_binary(data).ok()?;
    let format = format!("{:?}", b.format).to_ascii_lowercase();
    if format == "raw" {
        return None;
    }
    let (code, family) = told.map_or(("native".to_string(), None), |(c, f)| (code_name(c), Some(f.to_string())));
    let mut m = module(&format, b.kind.to_string(), code, family);
    m.imports = b.libraries.clone();
    m.imports.dedup();
    if let Ok(h) = pe::headers(data) {
        if let Some(t) = pe::export_table(data, &h) {
            m.exports_truncated = t.truncated;
            m.exports = t.entries.into_iter().map(|e| ExportRow { ordinal: e.ordinal, name: e.name, forwarder: e.forwarder }).collect();
        }
        m.company = pe::read_file_version(std::io::Cursor::new(data))
            .and_then(|v| v.strings.get("CompanyName").map(|c| c.trim().to_string()))
            .filter(|c| !c.is_empty());
    } else {
        m.exports = b.exports.iter().map(|e| ExportRow { ordinal: 0, name: Some(e.name.clone()), forwarder: None }).collect();
    }
    Some(m)
}

fn code_name(c: entry::Code) -> String {
    serde_json::to_value(c).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_else(|| "native".into())
}

/// Whose a module is, and why: the person's word first, then the catalogue's runtimes, then
/// version information against the main program's.
pub fn owner_of(name: &str, company: Option<&str>, main_company: Option<&str>, is_main: bool, said: Option<&str>) -> (&'static str, String) {
    if let Some(s) = said {
        let o = match s.trim().to_ascii_lowercase().as_str() {
            "own" => "own",
            "runtime" => "runtime",
            "third_party" | "third-party" | "third party" => "third_party",
            _ => "unclear",
        };
        if o != "unclear" {
            return (o, "the person's word".into());
        }
    }
    if is_main {
        return ("own", "the main program".into());
    }
    if let Some(e) = entry::runtime_of(name) {
        return ("runtime", format!("{}'s runtime, which the catalogue names", e.name));
    }
    match (company, main_company) {
        (Some(c), Some(m)) if c.eq_ignore_ascii_case(m) => ("own", format!("its version information names the main program's company ({c})")),
        (Some(c), Some(m)) => ("third_party", format!("its version information names {c}, the main program's names {m}")),
        _ => ("unclear", "nothing in it says whose it is: ask the person".into()),
    }
}

/// Own modules in rebuild order (each after the modules it imports), and those in a loop.
pub fn rebuild_order(own: &BTreeMap<String, Vec<String>>) -> (Vec<String>, Vec<String>) {
    let mut done: BTreeSet<String> = BTreeSet::new();
    let mut order = Vec::new();
    let mut left: BTreeSet<String> = own.keys().cloned().collect();
    loop {
        let ready: Vec<String> =
            left.iter().filter(|m| own.get(*m).into_iter().flatten().all(|d| done.contains(d) || !own.contains_key(d) || d == *m)).cloned().collect();
        if ready.is_empty() {
            break;
        }
        for m in ready {
            left.remove(&m);
            done.insert(m.clone());
            order.push(m);
        }
    }
    let cycles: Vec<String> = left.iter().cloned().collect();
    order.extend(cycles.iter().cloned());
    (order, cycles)
}

/// A module's export definitions (`LIBRARY`, `EXPORTS`), keeping each name and ordinal.
pub fn exports_def(name: &str, exports: &[ExportRow]) -> String {
    let mut out = format!("LIBRARY \"{name}\"\nEXPORTS\n");
    for e in exports.iter().take(MAX_EXPORTS) {
        let line = match (&e.name, &e.forwarder) {
            (Some(n), Some(f)) => format!("  {n} = {f} @{}\n", e.ordinal),
            (Some(n), None) => format!("  {n} @{}\n", e.ordinal),
            // Exported by ordinal only: the definition needs a name, which NONAME keeps out of the table.
            (None, Some(f)) => format!("  __ordinal_{0} = {f} @{0} NONAME\n", e.ordinal),
            (None, None) => format!("  __ordinal_{0} @{0} NONAME\n", e.ordinal),
        };
        out.push_str(&line);
    }
    out
}

fn native_modules_inventory(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: Params = parse_params(params.clone())?;
    let target = workspace(ctx).ok().and_then(|ws| match &ws.manifest.target {
        TargetRef::Local { path } => Some(path.clone()),
        _ => None,
    });
    let folder = match (&p.folder, &target) {
        (Some(f), _) => PathBuf::from(f),
        (None, Some(t)) if t.is_dir() => t.clone(),
        (None, Some(t)) => t.parent().map(Path::to_path_buf).unwrap_or_default(),
        (None, None) => return Err(ToolError::invalid("give folder: there's no open project with a target")),
    };
    if !folder.is_absolute() || !folder.is_dir() {
        return Err(ToolError::invalid(format!("{} isn't a folder (an absolute path)", folder.display())));
    }
    let max = p.max_modules.clamp(1, MAX_MODULES);
    let mut files = Vec::new();
    walk(&folder, &mut files);
    let files_capped = files.len() >= MAX_FILES;
    let mut modules: Vec<Module> = Vec::new();
    let mut skipped_big = 0usize;
    for path in &files {
        ctx.cancel.check()?;
        if modules.len() >= max {
            break;
        }
        let Ok(meta) = std::fs::metadata(path) else { continue };
        if meta.len() > MAX_FILE {
            skipped_big += 1;
            continue;
        }
        let Ok(data) = std::fs::read(path) else { continue };
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let rel = path.strip_prefix(&folder).map(|r| r.display().to_string().replace('\\', "/")).unwrap_or_else(|_| name.clone());
        if let Some(m) = read_module(&data, name, rel) {
            modules.push(m);
        }
    }
    let total = modules.len();
    // The main program: named, the target file, else the folder's only executable.
    let main =
        p.main.clone().or_else(|| target.as_ref().filter(|t| t.is_file()).and_then(|t| t.file_name()).map(|n| n.to_string_lossy().into_owned())).or_else(
            || {
                let exes: Vec<&Module> = modules.iter().filter(|m| m.kind == "executable" && !m.name.to_ascii_lowercase().ends_with(".dll")).collect();
                (exes.len() == 1).then(|| exes[0].name.clone())
            },
        );
    let main_company = main.as_ref().and_then(|n| modules.iter().find(|m| m.name.eq_ignore_ascii_case(n))).and_then(|m| m.company.clone());
    let said: BTreeMap<String, String> = p.owners.iter().map(|(k, v)| (k.to_ascii_lowercase(), v.clone())).collect();
    let names: BTreeMap<String, String> = modules.iter().map(|m| (m.name.to_ascii_lowercase(), m.name.clone())).collect();
    let exclude = workspace(ctx).map(|ws| ws.manifest.match_exclude.clone()).unwrap_or_default();
    let mut outside = BTreeSet::new();
    for m in &mut modules {
        let is_main = main.as_ref().is_some_and(|n| n.eq_ignore_ascii_case(&m.name));
        let (o, why) = if crate::workspace::match_excluded(&exclude, &m.path) {
            (EXCLUDED, "the person left it out of matching (project_match_set's exclude)".to_string())
        } else {
            owner_of(&m.name, m.company.as_deref(), main_company.as_deref(), is_main, said.get(&m.name.to_ascii_lowercase()).map(String::as_str))
        };
        m.owner = o.into();
        m.because = why;
        for i in &m.imports {
            match names.get(&i.to_ascii_lowercase()) {
                Some(n) if !n.eq_ignore_ascii_case(&m.name) => m.depends_on.push(n.clone()),
                Some(_) => {}
                None => {
                    outside.insert(i.clone());
                }
            }
        }
    }
    let own: BTreeMap<String, Vec<String>> = modules.iter().filter(|m| m.owner == "own").map(|m| (m.name.clone(), m.depends_on.clone())).collect();
    let (order, cycles) = rebuild_order(&own);
    let inv = Inventory {
        version: MODULES_VERSION,
        folder: folder.display().to_string(),
        main: main.clone(),
        modules,
        order,
        outside: outside.into_iter().collect(),
        cycles,
    };
    let unclear: Vec<&str> = inv.modules.iter().filter(|m| m.owner == "unclear").map(|m| m.name.as_str()).collect();
    let mut result = serde_json::to_value(&inv).map_err(|e| ToolError::internal(e.to_string()))?;
    if !unclear.is_empty() {
        result["ask"] = json!({
            "modules": unclear,
            "question": format!(
                "Which of these are the program's own (written for it, to be rebuilt), and which come from someone else (a runtime or a library it ships)? {}",
                unclear.join(", ")
            ),
        });
    }
    if p.save {
        let ws = workspace(ctx)?;
        let dir = ws.app_dir().join(accuracy::MATCH_DIR);
        let text = serde_json::to_string_pretty(&inv).map_err(|e| ToolError::internal(e.to_string()))?;
        write_checked(ctx, &dir.join(MODULES), &text)?;
        let mut defs = Vec::new();
        for m in inv.own().into_iter().filter(|m| !m.exports.is_empty() && m.format == "pe") {
            let sub = accuracy::module_dir(&m.name).map_err(ToolError::invalid)?;
            let path = dir.join(sub).join(EXPORTS_DEF);
            write_checked(ctx, &path, &exports_def(&m.name, &m.exports))?;
            defs.push(format!("app/{}/{sub}/{EXPORTS_DEF}", accuracy::MATCH_DIR));
        }
        result["saved"] = json!(format!("app/{}/{MODULES}", accuracy::MATCH_DIR));
        result["exports_defs"] = json!(defs);
    }
    let own_n = inv.order.len();
    let summary = format!(
        "{total} module(s) in {}: {own_n} the program's own (rebuild order: {}), {} runtime, {} third-party, {} unclear{}, {} left out at the person's word; {} imported librar(ies) aren't in the folder.",
        folder.display(),
        if inv.order.is_empty() { "none".to_string() } else { inv.order.join(", ") },
        inv.modules.iter().filter(|m| m.owner == "runtime").count(),
        inv.modules.iter().filter(|m| m.owner == "third_party").count(),
        unclear.len(),
        if unclear.is_empty() { String::new() } else { " (ask the person: the result's ask)".to_string() },
        inv.modules.iter().filter(|m| m.owner == EXCLUDED).count(),
        inv.outside.len()
    );
    let mut limits = vec![Limitation::new(
        "owner_from_names_and_versions",
        "Whose a module is comes from the person's word, the catalogue's runtime names and the version information's company; a library the program's makers wrote but labelled differently reads as third-party until the person says otherwise.",
    )];
    if !inv.cycles.is_empty() {
        limits.push(Limitation::new(
            "import_cycle",
            format!("These import each other in a loop, so no order puts each after its dependencies: {}", inv.cycles.join(", ")),
        ));
    }
    if files_capped || total >= max {
        limits.push(Limitation::new("capped", format!("The search stopped at {MAX_FILES} files or {max} modules: more may exist.")));
    }
    if skipped_big > 0 {
        limits.push(Limitation::new("too_big", format!("{skipped_big} file(s) over {} MB weren't read.", MAX_FILE >> 20)));
    }
    let ev = super::native_formats::builder(ctx, INVENTORY_TOOL, craft_anything_evidence::Subject::default(), params)
        .result(result)
        .summary(summary)
        .confidence(if unclear.is_empty() { Confidence::Observed } else { Confidence::Inferred })
        .limitations(limits)
        .coverage(Coverage {
            status: if files_capped || total >= max { CoverageStatus::Partial } else { CoverageStatus::Complete },
            examined: Some(total as u64),
            total: None,
            next_offset: None,
        })
        .build()?;
    Ok(ToolOutput::evidence(ev))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modules_rebuild_after_what_they_import_and_a_loop_is_said() {
        let own: BTreeMap<String, Vec<String>> = [
            ("app.exe".to_string(), vec!["core.dll".to_string(), "ui.dll".to_string(), "KERNEL32.dll".to_string()]),
            ("ui.dll".to_string(), vec!["core.dll".to_string()]),
            ("core.dll".to_string(), vec![]),
        ]
        .into_iter()
        .collect();
        let (order, cycles) = rebuild_order(&own);
        let at = |n: &str| order.iter().position(|x| x == n).unwrap();
        assert!(at("core.dll") < at("ui.dll") && at("ui.dll") < at("app.exe"), "{order:?}");
        assert!(cycles.is_empty());
        let looped: BTreeMap<String, Vec<String>> =
            [("a.dll".to_string(), vec!["b.dll".to_string()]), ("b.dll".to_string(), vec!["a.dll".to_string()])].into_iter().collect();
        let (order, cycles) = rebuild_order(&looped);
        assert_eq!((order.len(), cycles.len()), (2, 2));
    }

    #[test]
    fn whose_a_module_is_comes_from_the_person_then_the_runtimes_then_the_company() {
        assert_eq!(owner_of("MSVBVM60.DLL", None, None, false, None).0, "runtime");
        assert_eq!(owner_of("x.dll", Some("Acme"), Some("acme"), false, None).0, "own");
        assert_eq!(owner_of("x.dll", Some("Other Co"), Some("Acme"), false, None).0, "third_party");
        assert_eq!(owner_of("x.dll", None, Some("Acme"), false, None).0, "unclear");
        assert_eq!(owner_of("x.dll", Some("Other Co"), Some("Acme"), false, Some("own")).0, "own");
        assert_eq!(owner_of("MSVBVM60.DLL", None, None, false, Some("own")).0, "own", "the person's word wins");
        assert_eq!(owner_of("app.exe", None, None, true, None).0, "own");
    }

    #[test]
    fn export_definitions_keep_names_ordinals_and_forwarders() {
        let def = exports_def(
            "core.dll",
            &[
                ExportRow { ordinal: 1, name: Some("Open".into()), forwarder: None },
                ExportRow { ordinal: 7, name: None, forwarder: None },
                ExportRow { ordinal: 9, name: Some("Heap".into()), forwarder: Some("NTDLL.RtlAllocateHeap".into()) },
            ],
        );
        assert!(def.starts_with("LIBRARY \"core.dll\"\nEXPORTS\n"));
        assert!(def.contains("  Open @1\n") && def.contains("@7 NONAME") && def.contains("Heap = NTDLL.RtlAllocateHeap @9"), "{def}");
    }

    /// Two modules in a folder: the program and a library it imports; the library is its own when
    /// its company is the program's, third-party when the person says so, and its exports are
    /// written as definitions.
    #[test]
    fn a_folders_modules_are_listed_with_their_dependencies_and_saved() {
        let dir = crate::testing::temp_dir();
        let lib = craft_anything_testkit::program_facts::pe_facts();
        // The program: the same image importing facts.dll where the library imports USER32.dll.
        let mut exe = lib.clone();
        let from = [b"USER32.dll".as_slice(), &[0]].concat();
        let mut at = 0;
        while let Some(i) = exe[at..].windows(from.len()).position(|w| w == from.as_slice()) {
            exe[at + i..at + i + from.len()].copy_from_slice(&[b"facts.dll".as_slice(), &[0, 0]].concat());
            at += i + from.len();
        }
        std::fs::write(dir.join("app.exe"), exe).unwrap();
        std::fs::write(dir.join("facts.dll"), lib).unwrap();
        std::fs::write(dir.join("readme.txt"), b"not a module").unwrap();
        let ws = crate::workspace::Workspace::create(&dir.join("p"), "p", "r", crate::workspace::TargetRef::Local { path: dir.join("app.exe") }).unwrap();
        let e = crate::Engine::new(crate::testing::session());
        e.session().ext.insert(std::sync::Arc::new(crate::inbox::InboxDir(ws.inbox_dir())));
        let call = |owners: Value| {
            e.call(INVENTORY_TOOL, json!({"folder": dir, "owners": owners, "save": true}), crate::CallOptions::new(crate::Caller::Agent))
                .map(|o| o.to_json())
                .unwrap_or_else(|e| panic!("{e:?}"))
        };
        let v = call(json!({}));
        let app = v["result"]["modules"].as_array().unwrap().iter().find(|m| m["name"] == "app.exe").cloned().unwrap();
        assert_eq!(app["depends_on"], json!(["facts.dll"]), "{v}");
        assert!(v["result"]["outside"].as_array().unwrap().iter().any(|x| x.as_str().is_some_and(|s| s.eq_ignore_ascii_case("KERNEL32.dll"))), "{v}");
        // Both name the same company in their version information: the library is the program's own.
        assert_eq!(v["result"]["order"], json!(["facts.dll", "app.exe"]), "{v}");
        let third = call(json!({"facts.dll": "third_party"}));
        assert_eq!(third["result"]["order"], json!(["app.exe"]), "the person's word wins: {third}");
        let def = std::fs::read_to_string(ws.app_dir().join(accuracy::MATCH_DIR).join("facts.dll").join(EXPORTS_DEF)).unwrap();
        assert!(def.contains("Alpha @5") && def.contains("Beta = NTDLL.RtlBeta @6") && def.contains("NONAME"), "{def}");
        assert!(read_inventory(&ws.app_dir()).is_some_and(|i| i.own().len() == 1), "the last saved inventory is kept");
    }

    /// A module the person left out of matching (the project's match_exclude, a name or a
    /// pattern in any case) is listed as excluded and never rebuilt, and a list saved before they
    /// excluded it leaves it out too.
    #[test]
    fn a_module_the_person_excluded_is_listed_as_excluded_and_never_rebuilt() {
        let dir = crate::testing::temp_dir();
        let lib = craft_anything_testkit::program_facts::pe_facts();
        std::fs::write(dir.join("app.exe"), &lib).unwrap();
        std::fs::write(dir.join("D3DDrv.dll"), &lib).unwrap();
        let mut ws = crate::workspace::Workspace::create(&dir.join("p"), "p", "r", crate::workspace::TargetRef::Local { path: dir.join("app.exe") }).unwrap();
        let e = crate::Engine::new(crate::testing::session());
        e.session().ext.insert(std::sync::Arc::new(crate::inbox::InboxDir(ws.inbox_dir())));
        let call = || {
            e.call(INVENTORY_TOOL, json!({"folder": dir, "save": true}), crate::CallOptions::new(crate::Caller::Agent))
                .map(|o| o.to_json())
                .unwrap_or_else(|e| panic!("{e:?}"))
        };
        let before = call();
        assert_eq!(before["result"]["order"].as_array().map(Vec::len), Some(2), "both are the program's own at first: {before}");
        let saved = read_inventory(&ws.app_dir()).unwrap();
        ws.set_person(|m| m.match_exclude = vec!["d3d*.DLL".into()]).unwrap();
        let ex = &ws.manifest.match_exclude;
        assert_eq!(saved.own_except(ex).iter().map(|m| m.name.as_str()).collect::<Vec<_>>(), ["app.exe"], "an older list leaves it out");
        let after = call();
        let d3d = after["result"]["modules"].as_array().unwrap().iter().find(|m| m["name"] == "D3DDrv.dll").cloned().unwrap();
        assert_eq!(d3d["owner"], EXCLUDED, "{after}");
        assert_eq!(after["result"]["order"], json!(["app.exe"]), "{after}");
    }
}

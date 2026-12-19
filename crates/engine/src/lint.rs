//! The lint rulesets a build's own code is held to, and the runner both the builder's
//! `build_lint_run` tool and the rebuild's lint check use. Rust goes through Clippy with
//! [`CLIPPY`] and [`RUSTC`] on top of its defaults, every warning an error; C and C++ through
//! clang-tidy with [`CLANG_TIDY`], or, without it, the compiler's own warnings ([`C_WARNINGS`],
//! [`CXX_WARNINGS`]) as errors. Each rule names the part of the code standards
//! (CODE-STANDARDS.md, written into every project) it enforces. A language whose tools aren't
//! installed is said to be unlinted, never failed.

use craft_anything_platform::process::Process;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// One rule: a lint, check or warning flag, and why it's in the set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rule {
    pub name: &'static str,
    pub why: &'static str,
}

const fn rule(name: &'static str, why: &'static str) -> Rule {
    Rule { name, why }
}

/// Clippy lints added to its default groups (correctness, suspicious, style, complexity, perf).
pub const CLIPPY: &[Rule] = &[
    rule("clippy::unwrap_used", "errors are handled or passed on, never unwrapped (standards 4); tests may unwrap"),
    rule("clippy::let_underscore_must_use", "a result is never thrown away with `let _` (standards 4)"),
    rule("clippy::checked_conversions", "conversions that can fail are checked (standards 4)"),
    rule("clippy::todo", "nothing unfinished is left in (standards 9)"),
    rule("clippy::unimplemented", "nothing unfinished is left in (standards 9)"),
    rule("clippy::dbg_macro", "debug output is taken out before a step is done (standards 9)"),
    rule("clippy::allow_attributes_without_reason", "an exception to a lint says why, with its evidence (standards 9)"),
    rule("clippy::wildcard_imports", "names are imported explicitly (standards 9)"),
    rule("clippy::unreadable_literal", "long numbers are grouped and named (standards 2)"),
    rule("clippy::undocumented_unsafe_blocks", "every unsafe block says why it's sound (standards 6)"),
    rule("clippy::multiple_unsafe_ops_per_block", "unsafe blocks are kept small (standards 6); not in `#![no_std]` code (a kernel, firmware)"),
    rule("clippy::cast_ptr_alignment", "pointer casts keep their alignment (standards 6)"),
    rule("clippy::mem_forget", "resources are released, not forgotten (standards 3)"),
    rule("clippy::large_stack_arrays", "large arrays don't go on a fixed-size stack (standards 1)"),
];

/// Rules that don't apply to a `#![no_std]` package (a kernel, firmware, a bootloader): there
/// nearly every line touches raw memory, page tables or device registers, and one operation per
/// `unsafe` block turned an xv6 kernel translated from C into about 1,000 blocks; a builder spent
/// five hours on scripts to split them and the code wasn't safer for it. Every block still needs
/// its `SAFETY:` comment (`undocumented_unsafe_blocks`), as Rust for Linux asks.
pub const NOT_FOR_NO_STD: &[&str] = &["clippy::multiple_unsafe_ops_per_block"];

/// Whether the Cargo package at `dir` is `#![no_std]`: its library or binary root says so.
pub fn is_no_std(dir: &Path) -> bool {
    ["src/main.rs", "src/lib.rs"].iter().any(|f| {
        std::fs::read_to_string(dir.join(f))
            .is_ok_and(|t| t.lines().take(200).map(str::trim).any(|l| l.starts_with("#![") && l.contains("no_std") && !l.starts_with("#![cfg_attr(test")))
    })
}

/// The nearest Cargo package above `file`, up to `root`.
fn package_of(file: &Path, root: &Path) -> Option<PathBuf> {
    let mut d = file.parent();
    while let Some(dir) = d {
        if dir.join("Cargo.toml").is_file() {
            return Some(dir.to_path_buf());
        }
        if dir == root {
            return None;
        }
        d = dir.parent();
    }
    None
}

/// Whether a finding of `rule` in the file `at` doesn't count: the rule is one of
/// [`NOT_FOR_NO_STD`] and the file's package is `#![no_std]` (`cache` keeps each package's answer).
fn exempt(rule: &str, at: &Path, root: &Path, cache: &mut std::collections::HashMap<PathBuf, bool>) -> bool {
    NOT_FOR_NO_STD.contains(&rule) && package_of(at, root).is_some_and(|pkg| *cache.entry(pkg.clone()).or_insert_with(|| is_no_std(&pkg)))
}

/// rustc lints added to its defaults.
pub const RUSTC: &[Rule] = &[
    rule("unsafe_op_in_unsafe_fn", "unsafe operations sit in their own unsafe blocks, even in unsafe functions (standards 6)"),
    rule("rust_2018_idioms", "current Rust idioms"),
];

/// Settings for Clippy (given through `CLIPPY_CONF_DIR`): tests may unwrap, expect and print.
pub const CLIPPY_CONF: &str = "allow-unwrap-in-tests = true\nallow-expect-in-tests = true\nallow-dbg-in-tests = true\n";

/// clang-tidy checks, in its own glob syntax: everything not named is off.
pub const CLANG_TIDY: &[Rule] = &[
    rule("-*", "only the checks below"),
    rule("clang-diagnostic-*", "the compiler's own warnings, the ones listed for C and C++ below"),
    rule("clang-analyzer-*", "null dereferences, leaks, use after free, uninitialized reads (standards 3)"),
    rule("bugprone-*", "off-by-one, misplaced widening, suspicious memory and string calls (standards 3)"),
    rule("-bugprone-easily-swappable-parameters", "too noisy to be required"),
    rule("-bugprone-reserved-identifier", "kernels and runtimes name things the way the original does"),
    rule("cert-*", "unchecked results and other CERT rules (standards 1, 4)"),
    rule("-cert-dcl37-c", "kernels and runtimes name things the way the original does"),
    rule("-cert-dcl51-cpp", "kernels and runtimes name things the way the original does"),
    rule("misc-redundant-expression", "expressions that can't mean what they say"),
    rule("misc-misplaced-const", "const on the pointer, not what it points to"),
    rule("performance-*", "needless copies, and moves that can't throw (standards 3)"),
    rule("portability-*", "code that only works on one compiler"),
    rule("readability-misleading-indentation", "indentation that hides what an if covers"),
    rule("readability-duplicate-include", "each header once"),
    rule("cppcoreguidelines-pro-type-member-init", "every member is initialised"),
    rule("cppcoreguidelines-special-member-functions", "a class that manages a resource defines all of its copy, move and destroy functions"),
    rule("cppcoreguidelines-virtual-class-destructor", "a base class's destructor is virtual or protected"),
    rule("cppcoreguidelines-use-enum-class", "scoped enums, not plain ones"),
    rule("modernize-use-nullptr", "nullptr, not 0 or NULL"),
    rule("modernize-use-override", "overriding functions say override"),
    rule("modernize-use-using", "alias declarations, not typedefs"),
    rule("modernize-make-unique", "std::make_unique, not new"),
    rule("modernize-make-shared", "std::make_shared, not new"),
    rule("modernize-avoid-bind", "lambdas, not std::bind"),
];

/// Warnings a C compiler gives as errors when clang-tidy isn't there.
pub const C_WARNINGS: &[Rule] = &[
    rule("-Wall", "the compiler's recommended warnings"),
    rule("-Wextra", "more of them: signed/unsigned comparisons, unused parameters"),
    rule("-Wshadow", "a name that hides another"),
    rule("-Wformat=2", "format strings that don't match their arguments"),
    rule("-Wimplicit-fallthrough", "a switch case that runs into the next without saying so"),
    rule("-Wvla", "no variable-length arrays on a fixed-size stack"),
    rule("-Wundef", "an undefined macro in #if"),
    rule("-Wcast-align", "pointer casts that lose alignment"),
    rule("-Wpointer-arith", "arithmetic on void pointers"),
    rule("-Wwrite-strings", "string literals are const"),
    rule("-Wstrict-prototypes", "functions declare their parameters"),
    rule("-Werror=implicit-function-declaration", "every function is declared before it's called"),
];

/// Warnings a C++ compiler gives as errors when clang-tidy isn't there.
pub const CXX_WARNINGS: &[Rule] = &[
    rule("-Wall", "the compiler's recommended warnings"),
    rule("-Wextra", "more of them: signed/unsigned comparisons, unused parameters"),
    rule("-Wshadow", "a name that hides another"),
    rule("-Wformat=2", "format strings that don't match their arguments"),
    rule("-Wimplicit-fallthrough", "a switch case that runs into the next without saying so"),
    rule("-Wcast-align", "pointer casts that lose alignment"),
    rule("-Wnon-virtual-dtor", "a class with virtual functions has a virtual destructor"),
    rule("-Woverloaded-virtual", "an overload that hides a virtual function"),
    rule("-Wsuggest-override", "overriding functions say override"),
    rule("-Wzero-as-null-pointer-constant", "nullptr, not 0 or NULL"),
    rule("-Wpessimizing-move", "std::move that stops copy elision"),
    rule("-Wredundant-move", "std::move that does nothing"),
];

/// Most findings kept (the count says how many there were).
const MAX_KEPT: usize = 300;
/// Most source files and Cargo projects looked at.
const MAX_FILES: usize = 4_000;
/// Folders that hold build output or dependencies, not the build's own code.
const SKIP: &[&str] = &["target", "node_modules", "dist", "build", "out", "obj", "bin", "vendor", "third_party", "external", "deps"];
const C_EXT: &[&str] = &["c"];
const CXX_EXT: &[&str] = &["cc", "cpp", "cxx", "c++"];
const HEADER_EXT: &[&str] = &["h", "hh", "hpp", "hxx"];

/// One thing a linter found.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
pub struct Finding {
    /// Relative to the folder linted, with `/`.
    pub file: String,
    pub line: u32,
    /// The lint, check or warning flag.
    pub rule: String,
    pub message: String,
}

/// What a lint run did and found.
#[derive(Debug, Default, Clone, serde::Serialize)]
pub struct Report {
    /// What ran, and where ("clippy in kernel/").
    pub ran: Vec<String>,
    /// Findings, cut to [`MAX_KEPT`]; `total` has the count.
    pub findings: Vec<Finding>,
    pub total: usize,
    /// Code that couldn't be linted, and why (no linter installed, a header that can't be found).
    pub unlinted: Vec<String>,
    /// How many findings each rule has, all of them counted: the summary to read first.
    pub by_rule: std::collections::BTreeMap<String, usize>,
}

impl Report {
    /// No findings. Code that couldn't be linted doesn't fail it: `unlinted` says so.
    pub fn passed(&self) -> bool {
        self.total == 0
    }

    /// The rules with the most findings first, as "rule ×n".
    pub fn summary(&self) -> String {
        let mut rules: Vec<(&String, &usize)> = self.by_rule.iter().collect();
        rules.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
        rules.iter().map(|(r, n)| format!("{r} ×{n}")).collect::<Vec<_>>().join(", ")
    }

    pub fn add(&mut self, mut found: Vec<Finding>) {
        found.sort();
        found.dedup();
        for f in &found {
            *self.by_rule.entry(f.rule.clone()).or_default() += 1;
        }
        self.total += found.len();
        let room = MAX_KEPT.saturating_sub(self.findings.len());
        self.findings.extend(found.into_iter().take(room));
    }
}

/// How each lint program is run: its limit and how it's stopped.
pub struct Run {
    pub timeout: Duration,
    pub cancel: std::sync::Arc<dyn Fn() -> bool + Send + Sync>,
    /// Where [`CLIPPY_CONF`] is written for Clippy (a folder of ours, never the app).
    pub conf_dir: PathBuf,
    /// Use clang-tidy for C and C++ when it's installed; false uses the compiler's warnings only.
    pub clang_tidy: bool,
    /// The C/C++ compiler for the warnings-only lint, instead of the first of clang, gcc and cc
    /// (and their C++ names) found on the PATH.
    pub compiler: Option<PathBuf>,
}

/// Lint the code under `app`: every Cargo project, then the C and C++ files.
pub fn lint(app: &Path, run: &Run) -> Report {
    let mut report = Report::default();
    let mut cargo = Vec::new();
    let mut c = Vec::new();
    let mut cxx = Vec::new();
    let mut headers = BTreeSet::new();
    walk(app, 0, &mut |p: &Path| {
        let ext = p.extension().and_then(|x| x.to_str()).map(str::to_ascii_lowercase).unwrap_or_default();
        if p.file_name().is_some_and(|n| n == "Cargo.toml") {
            if let Some(d) = p.parent() {
                cargo.push(d.to_path_buf());
            }
        } else if C_EXT.contains(&ext.as_str()) {
            c.push(p.to_path_buf());
        } else if CXX_EXT.contains(&ext.as_str()) {
            cxx.push(p.to_path_buf());
        } else if HEADER_EXT.contains(&ext.as_str())
            && let Some(d) = p.parent()
        {
            headers.insert(d.to_path_buf());
        }
    });
    let roots = cargo_roots(cargo);
    for root in &roots {
        clippy(app, root, &roots, run, &mut report);
    }
    if !c.is_empty() || !cxx.is_empty() {
        let includes: Vec<PathBuf> = headers.into_iter().take(64).collect();
        c_family(app, &c, &cxx, &includes, run, &mut report);
    }
    report
}

/// Every file under `dir`, build output and dependencies skipped.
fn walk(dir: &Path, depth: usize, each: &mut dyn FnMut(&Path)) {
    fn go(dir: &Path, depth: usize, seen: &mut usize, each: &mut dyn FnMut(&Path)) {
        if depth > 10 || *seen >= MAX_FILES {
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        let mut entries: Vec<_> = entries.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let p = e.path();
            let name = e.file_name().to_string_lossy().to_ascii_lowercase();
            let Ok(kind) = e.file_type() else { continue };
            if kind.is_dir() {
                if !name.starts_with('.') && !SKIP.contains(&name.as_str()) {
                    go(&p, depth + 1, seen, each);
                }
            } else if kind.is_file() {
                *seen += 1;
                each(&p);
            }
        }
    }
    let mut seen = 0;
    go(dir, depth, &mut seen, each);
}

/// The Cargo projects to lint: each one not inside another's workspace (a workspace lints its
/// members itself).
fn cargo_roots(mut dirs: Vec<PathBuf>) -> Vec<PathBuf> {
    dirs.sort();
    let workspaces: Vec<PathBuf> =
        dirs.iter().filter(|d| std::fs::read_to_string(d.join("Cargo.toml")).is_ok_and(|t| t.lines().any(|l| l.trim() == "[workspace]"))).cloned().collect();
    dirs.into_iter().filter(|d| !workspaces.iter().any(|w| w != d && d.starts_with(w))).collect()
}

fn rel(app: &Path, p: &Path) -> String {
    let shown = p.strip_prefix(app).unwrap_or(p).to_string_lossy().replace('\\', "/");
    if shown.is_empty() { ".".into() } else { shown }
}

/// The arguments after `--` for clippy-driver.
pub fn clippy_flags() -> Vec<String> {
    let mut v = Vec::new();
    for r in RUSTC.iter().chain(CLIPPY) {
        v.push("-W".to_string());
        v.push(r.name.to_string());
    }
    v.push("-D".into());
    v.push("warnings".into());
    v
}

fn clippy(app: &Path, root: &Path, roots: &[PathBuf], run: &Run, report: &mut Report) {
    let place = format!("{}/", rel(app, root)).replace("./", "");
    if let Err(e) = std::fs::create_dir_all(&run.conf_dir).and_then(|_| std::fs::write(run.conf_dir.join("clippy.toml"), CLIPPY_CONF)) {
        report.unlinted.push(format!("Rust in {place}: couldn't write Clippy's settings ({e})"));
        return;
    }
    let cancel = run.cancel.clone();
    let mut args = vec!["clippy".to_string(), "--message-format=json".into(), "--quiet".into(), "--".into()];
    args.extend(clippy_flags());
    let out = Process::new("cargo")
        .args(&args)
        .cwd(root)
        .env("CLIPPY_CONF_DIR", &run.conf_dir)
        .timeout(run.timeout)
        .stdout_cap(32 << 20)
        .stderr_cap(4 << 20)
        .cancel_when(move || cancel())
        .label("Clippy")
        .run();
    let out = match out {
        Ok(o) => o,
        Err(e) => {
            report.unlinted.push(format!("Rust in {place}: Clippy couldn't run: {}", e.message));
            return;
        }
    };
    let found = clippy_findings(&out.stdout_text(), root);
    let stderr = out.stderr_text();
    if !out.success && found.is_empty() {
        let why = if stderr.contains("no such command") || stderr.contains("not installed") {
            "Clippy isn't installed (rustup component add clippy)".to_string()
        } else {
            format!("Clippy stopped: {}", stderr.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("no output").trim())
        };
        report.unlinted.push(format!("Rust in {place}: {why}"));
        return;
    }
    report.ran.push(format!("Clippy in {place}"));
    let mut no_std: std::collections::HashMap<PathBuf, bool> = std::collections::HashMap::new();
    let found = found
        .into_iter()
        .filter_map(|f| {
            let at = normal(&root.join(&f.file));
            if exempt(&f.rule, &at, root, &mut no_std) {
                return None;
            }
            // A file another project owns (a module the host includes with #[path]) is linted
            // there, as that project uses it: here it would be all dead code.
            let elsewhere = !at.starts_with(root) && roots.iter().any(|o| o != root && at.starts_with(o));
            (!elsewhere).then(|| Finding { file: rel(app, &at), ..f })
        })
        .collect();
    report.add(found);
}

/// `p` with `.` and `..` taken out, without asking the file system.
fn normal(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            other => out.push(other),
        }
    }
    out
}

/// Findings from `cargo clippy --message-format=json`, files relative to `root`.
pub fn clippy_findings(json_lines: &str, root: &Path) -> Vec<Finding> {
    let mut out = Vec::new();
    for line in json_lines.lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else { continue };
        if v["reason"] != "compiler-message" {
            continue;
        }
        let m = &v["message"];
        if !matches!(m["level"].as_str(), Some("warning" | "error")) {
            continue;
        }
        let Some(span) = m["spans"].as_array().and_then(|s| s.iter().find(|s| s["is_primary"] == true)) else { continue };
        let file = span["file_name"].as_str().unwrap_or_default();
        // Only the project's own files: a path out of it is a dependency's or the toolchain's.
        let path = Path::new(file);
        let inside = if path.is_absolute() || path.has_root() { path.starts_with(root) } else { !file.starts_with("..") };
        if !inside || file.is_empty() {
            continue;
        }
        let rule = m["code"]["code"].as_str().unwrap_or(if m["level"] == "error" { "error" } else { "warning" }).to_string();
        out.push(Finding {
            file: file.replace('\\', "/"),
            line: u32::try_from(span["line_start"].as_u64().unwrap_or(0)).unwrap_or(u32::MAX),
            rule,
            message: m["message"].as_str().unwrap_or_default().chars().take(200).collect(),
        });
    }
    out
}

/// The checks for clang-tidy's `-checks=`.
pub fn clang_tidy_checks() -> String {
    CLANG_TIDY.iter().map(|r| r.name).collect::<Vec<_>>().join(",")
}

/// A compilation database the project keeps (CMake's or Bear's), in app/ or a build folder.
pub(crate) fn compile_db(app: &Path) -> Option<PathBuf> {
    ["", "build", "out", "cmake-build-debug"].iter().map(|d| app.join(d)).find(|d| d.join("compile_commands.json").is_file())
}

fn c_family(app: &Path, c: &[PathBuf], cxx: &[PathBuf], includes: &[PathBuf], run: &Run, report: &mut Report) {
    let inc: Vec<String> = includes.iter().map(|d| format!("-I{}", craft_anything_platform::process::native_path(d).to_string_lossy())).collect();
    let tidy = if run.clang_tidy { craft_anything_platform::which::which("clang-tidy") } else { None };
    for (files, lang, std, compilers, warnings) in
        [(c, "C", "-std=gnu17", ["clang", "gcc", "cc"], C_WARNINGS), (cxx, "C++", "-std=gnu++20", ["clang++", "g++", "c++"], CXX_WARNINGS)]
    {
        if files.is_empty() {
            continue;
        }
        let names: Vec<String> = files.iter().map(|f| craft_anything_platform::process::native_path(f).to_string_lossy().to_string()).collect();
        let (program, runs, what) = if let Some(t) = &tidy {
            let mut a = vec![format!("-checks={}", clang_tidy_checks()), "-warnings-as-errors=*".into(), "--quiet".into()];
            // The compiler's warnings too, so clang-tidy finds all the fallback would and more
            // (it reports them as clang-diagnostic-*): with a compilation database as well.
            a.extend(warnings.iter().map(|w| format!("--extra-arg={}", w.name)));
            let db = compile_db(app);
            if let Some(db) = &db {
                a.push(format!("-p={}", craft_anything_platform::process::native_path(db).to_string_lossy()));
            }
            a.extend(names.iter().cloned());
            if db.is_none() {
                a.push("--".into());
                a.push(std.into());
                a.extend(inc.iter().cloned());
            }
            (t.clone(), vec![a], "clang-tidy")
        } else if let Some(cc) = run.compiler.clone().or_else(|| compilers.iter().find_map(|c| craft_anything_platform::which::which(c))) {
            let mut common = vec![std.to_string()];
            common.extend(warnings.iter().map(|w| w.name.to_string()));
            common.extend(inc.iter().cloned());
            let runs = if is_clang(&cc) {
                // clang gives every warning while only parsing, all files in one run.
                let mut a = vec!["-fsyntax-only".to_string()];
                a.extend(common);
                a.extend(names.iter().cloned());
                vec![a]
            } else {
                // gcc finds a fallthrough (and others) only while it compiles: each file is
                // compiled to nowhere, one at a time, as -o takes one output.
                let null = if cfg!(windows) { "NUL" } else { "/dev/null" };
                names.iter().map(|n| [vec!["-c".to_string(), "-O1".into(), "-o".into(), null.into()], common.clone(), vec![n.clone()]].concat()).collect()
            };
            (cc, runs, "the compiler's warnings")
        } else {
            report.unlinted.push(format!("{lang} ({} files): neither clang-tidy nor a {lang} compiler is installed", files.len()));
            continue;
        };
        let deadline = std::time::Instant::now() + run.timeout;
        let mut text = String::new();
        let mut failed_code: Option<Option<i32>> = None;
        let mut couldnt = None;
        for args in &runs {
            let cancel = run.cancel.clone();
            let out = Process::new(&program)
                .args(args)
                .env("PATH", own_dir_first(&program))
                .cwd(app)
                .timeout(deadline.saturating_duration_since(std::time::Instant::now()))
                .stdout_cap(16 << 20)
                .stderr_cap(16 << 20)
                .cancel_when(move || cancel())
                .label("the C/C++ lint")
                .run();
            match out {
                Ok(o) => {
                    text.push_str(&format!("{}\n{}\n", o.stdout_text(), o.stderr_text()));
                    if !o.success && failed_code.is_none() {
                        failed_code = Some(o.code);
                    }
                }
                Err(e) => {
                    couldnt = Some(e.message);
                    break;
                }
            }
        }
        if let Some(why) = couldnt {
            report.unlinted.push(format!("{lang}: {what} couldn't run: {why}"));
            continue;
        }
        struct Ran {
            success: bool,
            code: Option<i32>,
        }
        let out = Ran { success: failed_code.is_none(), code: failed_code.flatten() };
        let (found, missing) = c_findings(&text, app);
        if !missing.is_empty() {
            // Our flags aren't the project's: a header we can't find says nothing about the code.
            report.unlinted.push(format!(
                "{lang}: {what} couldn't find {} (give the project a compile_commands.json: CMake's CMAKE_EXPORT_COMPILE_COMMANDS, or Bear)",
                missing.into_iter().take(3).collect::<Vec<_>>().join(", ")
            ));
            continue;
        }
        if !out.success && found.is_empty() {
            let last = text.lines().rev().find(|l| !l.trim().is_empty()).map(str::trim).map(String::from);
            report.unlinted.push(format!(
                "{lang}: {what} exited {} with {}",
                out.code.map_or("by a signal".into(), |c| c.to_string()),
                last.unwrap_or_else(|| "no output (try it on a one-line file: the compiler may be broken)".into())
            ));
            continue;
        }
        report.ran.push(format!("{what} on {} {lang} files", files.len()));
        report.add(found);
    }
}

/// Whether a compiler is clang (by its name: `clang`, `clang++`, `clang-19`…).
fn is_clang(program: &Path) -> bool {
    program.file_stem().is_some_and(|s| s.to_string_lossy().to_ascii_lowercase().starts_with("clang"))
}

/// The search path with `program`'s own folder first. A toolchain's programs load the DLLs beside
/// them on Windows only if nothing earlier on the PATH has one of the same name: Git for Windows
/// puts its own, older MinGW folder first, and MSYS2's gcc then started cc1.exe with Git's
/// libgmp and libzstd, which exited 127 with no output on every file.
pub(crate) fn own_dir_first(program: &Path) -> std::ffi::OsString {
    let rest = std::env::var_os("PATH").unwrap_or_default();
    let Some(dir) = program.parent().filter(|d| !d.as_os_str().is_empty()) else { return rest };
    let dirs = std::iter::once(dir.to_path_buf()).chain(std::env::split_paths(&rest).filter(|p| p != dir));
    std::env::join_paths(dirs).unwrap_or(rest)
}

/// Findings from clang-tidy's or a compiler's `file:line:col: warning: text [rule]` lines, and
/// the headers it couldn't find.
pub fn c_findings(text: &str, app: &Path) -> (Vec<Finding>, Vec<String>) {
    let mut found = Vec::new();
    let mut missing = Vec::new();
    for line in text.lines() {
        let Some((at, level, rest)) = [": warning: ", ": error: ", ": fatal error: "].iter().find_map(|k| line.find(k).map(|i| (i, *k, i + k.len()))) else {
            continue;
        };
        let place = line.get(..at).unwrap_or_default();
        let message = line.get(rest..).unwrap_or_default().trim();
        if message.contains("file not found") || message.contains("No such file or directory") {
            missing.push(message.split('\'').nth(1).or_else(|| message.split(':').next()).unwrap_or(message).trim().to_string());
            continue;
        }
        // file:line:col, where the file may hold a drive letter's colon.
        let mut parts = place.rsplitn(3, ':');
        let (Some(_col), Some(line_no), Some(file)) = (parts.next(), parts.next(), parts.next()) else { continue };
        let Ok(line_no) = line_no.trim().parse::<u32>() else { continue };
        let (message, rule) = match (message.rfind(" ["), message.ends_with(']')) {
            (Some(i), true) => (message.get(..i).unwrap_or(message), message.get(i + 2..message.len() - 1).unwrap_or_default()),
            _ => (message, if level.contains("error") { "error" } else { "warning" }),
        };
        // clang-tidy names why a warning failed beside the check: keep the check alone.
        let rule = rule.split(',').find(|r| !r.starts_with('-') || r.starts_with("-W")).unwrap_or(rule);
        found.push(Finding { file: rel(app, Path::new(file.trim())), line: line_no, rule: rule.to_string(), message: message.chars().take(200).collect() });
    }
    (found, missing)
}

/// The rulesets, for the standards file the builder reads.
pub fn rules_markdown() -> String {
    let list = |rules: &[Rule]| rules.iter().map(|r| format!("- `{}`: {}", r.name, r.why)).collect::<Vec<_>>().join("\n");
    format!(
        "## Lints\n\nThe lint check runs these on app/ after each build, and `build_lint_run` runs them whenever you ask; a build with findings doesn't pass. Fix what each finding points at. An exception the original forces on you is written `#[expect(lint, reason = \"…\")]` (or `// NOLINT(check): reason` in C and C++) with the evidence in the reason; dead code and unused items are never excepted.\n\n### Rust: Clippy\n\nEvery warning is an error (`-D warnings`): rustc's and Clippy's defaults, and these. Tests may unwrap.\n\n{}\n\n### C and C++: clang-tidy\n\nWith the project's compile_commands.json when it has one. Every finding is an error.\n\n{}\n\n### C and C++ without clang-tidy: the compiler's warnings, as errors\n\nC (`-std=gnu17`):\n\n{}\n\nC++ (`-std=gnu++20`):\n\n{}\n",
        list(&[RUSTC, CLIPPY].concat()),
        list(CLANG_TIDY),
        list(C_WARNINGS),
        list(CXX_WARNINGS)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A file under a split with a hybrid.json gets its /I folders, split or joined, absolute or
    /// relative to the split; one outside a split gets none.
    #[test]
    fn a_splits_include_flags_reach_the_syntax_check() {
        let d = tempfile::tempdir().unwrap();
        let split = d.path().join("match/G.dll");
        std::fs::create_dir_all(split.join("src")).unwrap();
        let abs = d.path().join("supporting/genesis3d");
        std::fs::write(split.join("hybrid.json"), serde_json::json!({"extra_flags": ["/I", abs.to_string_lossy(), "/Iinclude", "/O2", "-Iother"]}).to_string())
            .unwrap();
        let got = hybrid_includes(&split.join("src"));
        assert_eq!(got, vec![abs, split.join("include"), split.join("other")]);
        assert!(hybrid_includes(d.path()).is_empty());
    }

    /// A split's own header is checked as the hybrid compiles it (C++ beside .cpp files, with its
    /// INCLUDE_ASM lines nothing), so a struct defined twice is found; a header elsewhere isn't
    /// checked on its own. Skipped where clang isn't installed.
    #[test]
    fn a_splits_own_header_is_syntax_checked() {
        let d = tempfile::tempdir().unwrap();
        let src = d.path().join("match/G.exe/src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("game.cpp"), "int main() { return 0; }\n").unwrap();
        let twice = "#define INCLUDE_ASM(f) __asm__(f)\nstruct T { int a; };\nstruct T { int a; };\n";
        std::fs::write(src.join("SArray.h"), twice).unwrap();
        std::fs::write(d.path().join("other.h"), twice).unwrap();
        assert!(c_syntax(&d.path().join("other.h"), None).is_none());
        let Some(said) = c_syntax(&src.join("SArray.h"), None) else { return };
        assert!(said["errors"].as_array().is_some_and(|e| !e.is_empty()), "{said}");
    }

    #[test]
    fn clippy_json_keeps_the_projects_own_findings() {
        let root = Path::new("/p/kernel");
        let lines = [
            r#"{"reason":"compiler-message","message":{"level":"warning","message":"used `unwrap()` on a `Result` value","code":{"code":"clippy::unwrap_used"},"spans":[{"is_primary":true,"file_name":"src/proc.rs","line_start":42}]}}"#,
            r#"{"reason":"compiler-message","message":{"level":"error","message":"unused variable: `x`","code":{"code":"unused_variables"},"spans":[{"is_primary":false,"file_name":"src/a.rs","line_start":1},{"is_primary":true,"file_name":"src/fs.rs","line_start":7}]}}"#,
            r#"{"reason":"compiler-message","message":{"level":"warning","message":"3 warnings emitted","code":null,"spans":[]}}"#,
            r#"{"reason":"compiler-message","message":{"level":"warning","message":"in a dependency","code":{"code":"x"},"spans":[{"is_primary":true,"file_name":"/home/u/.cargo/registry/x.rs","line_start":1}]}}"#,
            r#"{"reason":"compiler-message","message":{"level":"note","message":"a note","code":null,"spans":[{"is_primary":true,"file_name":"src/a.rs","line_start":1}]}}"#,
            r#"{"reason":"build-finished","success":false}"#,
            "not json",
        ]
        .join("\n");
        let found = clippy_findings(&lines, root);
        assert_eq!(found.len(), 2, "{found:?}");
        assert_eq!((found[0].file.as_str(), found[0].line, found[0].rule.as_str()), ("src/proc.rs", 42, "clippy::unwrap_used"));
        assert_eq!((found[1].file.as_str(), found[1].line, found[1].rule.as_str()), ("src/fs.rs", 7, "unused_variables"));
    }

    #[test]
    fn compiler_and_clang_tidy_lines_are_read_with_drive_letters_and_missing_headers() {
        let app = Path::new("D:/p/app");
        let text = "\
D:/p/app/src/main.c:12:5: warning: unused variable 'n' [-Wunused-variable]
D:/p/app/src/fs.cpp:30:9: error: use nullptr [modernize-use-nullptr,-warnings-as-errors]
src/proc.c:7:1: warning: no rule given
In file included from src/a.c:1:
src/a.c:1:10: fatal error: 'riscv.h' file not found
3 warnings generated.";
        let (found, missing) = c_findings(text, app);
        assert_eq!(missing, ["riscv.h"]);
        assert_eq!(found.len(), 3, "{found:?}");
        assert_eq!((found[0].file.as_str(), found[0].line, found[0].rule.as_str()), ("src/main.c", 12, "-Wunused-variable"));
        assert_eq!(found[1].rule, "modernize-use-nullptr", "the reason it failed is left out");
        assert_eq!(found[1].message, "use nullptr");
        assert_eq!((found[2].rule.as_str(), found[2].message.as_str()), ("warning", "no rule given"));
    }

    #[test]
    fn a_workspaces_members_are_linted_through_it_and_build_output_is_skipped() {
        let d = tempfile::tempdir().unwrap();
        let w = d.path().join("ws");
        std::fs::create_dir_all(w.join("member")).unwrap();
        std::fs::write(w.join("Cargo.toml"), "[workspace]\nmembers = [\"member\"]\n").unwrap();
        std::fs::write(w.join("member").join("Cargo.toml"), "[package]\n").unwrap();
        std::fs::create_dir_all(d.path().join("host")).unwrap();
        std::fs::write(d.path().join("host").join("Cargo.toml"), "[package]\n").unwrap();
        std::fs::create_dir_all(d.path().join("host").join("target").join("x")).unwrap();
        std::fs::write(d.path().join("host").join("target").join("x").join("Cargo.toml"), "[package]\n").unwrap();
        let mut cargo = Vec::new();
        walk(d.path(), 0, &mut |p: &Path| {
            if p.file_name().is_some_and(|n| n == "Cargo.toml") {
                cargo.push(p.parent().unwrap().to_path_buf());
            }
        });
        assert_eq!(cargo.len(), 3, "build output skipped");
        assert_eq!(cargo_roots(cargo), [d.path().join("host"), w]);
    }

    /// A kernel's one-op-per-block findings don't count; the same rule in an ordinary program, and
    /// the SAFETY-comment rule everywhere, still do. `no_std` only under test doesn't count.
    #[test]
    fn one_unsafe_op_per_block_is_not_asked_of_no_std_code() {
        let d = tempfile::tempdir().unwrap();
        let pkg = |name: &str, root: &str, file: &str, text: &str| {
            let p = d.path().join(name);
            std::fs::create_dir_all(p.join("src")).unwrap();
            std::fs::write(p.join("Cargo.toml"), "[package]\n").unwrap();
            std::fs::write(p.join("src").join(root), text).unwrap();
            p.join("src").join(file)
        };
        let kernel = pkg("kernel", "main.rs", "trap.rs", "//! The kernel.\n#![no_std]\n#![no_main]\n");
        let lib = pkg("shared", "lib.rs", "lib.rs", "#![cfg_attr(not(test), no_std)]\n");
        let host = pkg("host", "main.rs", "main.rs", "fn main() {}\n");
        let test_only = pkg("odd", "lib.rs", "lib.rs", "#![cfg_attr(test, no_std)]\n");
        let mut cache = std::collections::HashMap::new();
        let ops = "clippy::multiple_unsafe_ops_per_block";
        assert!(exempt(ops, &kernel, d.path(), &mut cache), "a kernel");
        assert!(exempt(ops, &lib, d.path(), &mut cache), "a no_std library");
        assert!(!exempt(ops, &host, d.path(), &mut cache), "an ordinary program");
        assert!(!exempt(ops, &test_only, d.path(), &mut cache), "no_std only under test");
        assert!(!exempt("clippy::undocumented_unsafe_blocks", &kernel, d.path(), &mut cache), "SAFETY comments are still asked for");
    }

    /// The real rules on a real app: set CRAFT_ANYTHING_LINT_APP to its folder.
    #[test]
    #[ignore = "set CRAFT_ANYTHING_LINT_APP"]
    fn live_lint_an_app() {
        let app = PathBuf::from(std::env::var("CRAFT_ANYTHING_LINT_APP").expect("an app folder"));
        let conf = tempfile::tempdir().unwrap();
        let run = Run {
            conf_dir: conf.path().to_path_buf(),
            timeout: Duration::from_secs(1800),
            cancel: std::sync::Arc::new(|| false),
            clang_tidy: false,
            compiler: None,
        };
        let r = lint(&app, &run);
        let mut by: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
        for f in &r.findings {
            *by.entry(f.rule.clone()).or_default() += 1;
        }
        println!("{} findings; ran {:?}; unlinted {:?}\n{by:#?}", r.total, r.ran, r.unlinted);
    }

    #[test]
    fn the_rules_are_written_out_with_their_reasons_and_every_rule_says_why() {
        let md = rules_markdown();
        for r in CLIPPY.iter().chain(RUSTC).chain(CLANG_TIDY).chain(C_WARNINGS).chain(CXX_WARNINGS) {
            assert!(!r.why.is_empty() && md.contains(r.name), "{}", r.name);
        }
        assert!(clippy_flags().ends_with(&["-D".to_string(), "warnings".to_string()]));
        assert!(clang_tidy_checks().starts_with("-*,"));
    }

    #[test]
    fn a_toolchains_own_folder_comes_first_on_its_path() {
        let dir = std::env::temp_dir().join("toolchain-bin");
        let path = own_dir_first(&dir.join("gcc.exe"));
        let dirs: Vec<PathBuf> = std::env::split_paths(&path).collect();
        assert_eq!(dirs.first(), Some(&dir));
        assert_eq!(dirs.iter().filter(|d| **d == dir).count(), 1);
        assert_eq!(own_dir_first(Path::new("gcc")), std::env::var_os("PATH").unwrap_or_default(), "a bare name keeps the PATH");
    }

    #[test]
    fn nothing_to_lint_passes_with_nothing_run() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("index.html"), "<p>hi</p>").unwrap();
        let run =
            Run { timeout: Duration::from_secs(5), cancel: std::sync::Arc::new(|| false), conf_dir: d.path().join("conf"), clang_tidy: true, compiler: None };
        let r = lint(d.path(), &run);
        assert!(r.passed() && r.ran.is_empty() && r.unlinted.is_empty());
    }
}

/// A live run on a real folder: `CRAFT_ANYTHING_LINT_DIR=<folder> cargo test -p craft-anything-engine live_lint -- --ignored --nocapture`.
#[cfg(test)]
#[test]
#[ignore = "runs Clippy and the C tools on a real folder"]
fn live_lint() {
    let Some(dir) = std::env::var_os("CRAFT_ANYTHING_LINT_DIR") else { return };
    let conf = tempfile::tempdir().unwrap();
    let run = Run {
        timeout: Duration::from_secs(1200),
        cancel: std::sync::Arc::new(|| false),
        conf_dir: conf.path().to_path_buf(),
        clang_tidy: std::env::var_os("CRAFT_ANYTHING_LINT_COMPILER_ONLY").is_none(),
        compiler: std::env::var_os("CRAFT_ANYTHING_LINT_CC").map(PathBuf::from),
    };
    let r = lint(Path::new(&dir), &run);
    println!("ran {:?}\nunlinted {:?}\ntotal {}", r.ran, r.unlinted, r.total);
    let mut by_rule = std::collections::BTreeMap::<&str, usize>::new();
    for f in &r.findings {
        *by_rule.entry(f.rule.as_str()).or_default() += 1;
    }
    println!(
        "{by_rule:#?}
all: {}",
        r.summary()
    );
    for f in r.findings.iter().take(40) {
        println!("{}:{} [{}] {}", f.file, f.line, f.rule, f.message);
    }
}

/// C and C++ sources (not headers, which only parse within a file that includes them) that a
/// syntax check reads.
const SYNTAX_CHECKED: &[&str] = &["c", "cc", "cpp", "cxx"];

/// Headers a matching split names as its authors did, compiled whole by the hybrid.
const SPLIT_HEADERS: &[&str] = &["h", "hpp", "hh", "hxx"];

/// Whether `dir` is a matching split's `src/` folder (`match/<program>/src`).
fn is_split_src(dir: &Path) -> bool {
    dir.file_name().is_some_and(|n| n == "src") && dir.parent().and_then(Path::parent).and_then(Path::file_name).is_some_and(|n| n == "match")
}

/// Whether a split's `src/` holds C++ files, so its headers are C++ too.
fn split_has_cpp(dir: &Path) -> bool {
    std::fs::read_dir(dir).is_ok_and(|r| {
        r.flatten().any(|e| e.path().extension().and_then(|x| x.to_str()).is_some_and(|x| matches!(x.to_ascii_lowercase().as_str(), "cpp" | "cc" | "cxx")))
    })
}

/// The most errors one syntax check reports.
const SYNTAX_ERRORS: usize = 10;

/// What clang's syntax check says about `file`, a C or C++ source: its errors in that file, each
/// with clang's own picture of the line (the caret under the spot, and a fix it suggests), or why
/// it couldn't check. Only errors: no warnings and no style, since neither changes what a compiler
/// makes. It reads Microsoft's dialect (the extensions MSVC accepts), with the file's folder, an
/// `include` folder beside or above it and each `include` folder in `toolchains` (system headers)
/// on the include path. `None` for another kind of file or when clang isn't installed.
pub(crate) fn c_syntax(file: &Path, toolchains: Option<&Path>) -> Option<serde_json::Value> {
    let ext = file.extension()?.to_str()?.to_ascii_lowercase();
    let dir = file.parent()?;
    // A matching split's own header (`src/SArray.h`) is a unit the hybrid compiles whole, so it's
    // checked as one: FDNY's builder left two copies of a struct in SArray.h three times, and heard
    // of it only from the next hybrid build.
    let split_header = SPLIT_HEADERS.contains(&ext.as_str()) && is_split_src(dir);
    if !SYNTAX_CHECKED.contains(&ext.as_str()) && !split_header {
        return None;
    }
    let cpp = ext != "c" && !(split_header && !split_has_cpp(dir));
    let clang = craft_anything_platform::which::which("clang")?;
    let mut args: Vec<String> = vec![
        "-fsyntax-only".into(),
        "-fno-color-diagnostics".into(),
        "-fms-extensions".into(),
        "-fms-compatibility".into(),
        "--target=i686-pc-windows-msvc".into(),
        "-w".into(),
        format!("-ferror-limit={SYNTAX_ERRORS}"),
        "-x".into(),
        if cpp { "c++".into() } else { "c".into() },
    ];
    if split_header || is_split_src(dir) {
        // As the hybrid compiles it: the split's INCLUDE_ASM lines are nothing there.
        args.push("-DCRAFT_HYBRID".into());
    }
    let mut local = vec![dir.to_path_buf()];
    for up in dir.ancestors().take(3) {
        local.push(up.join("include"));
    }
    local.extend(hybrid_includes(dir));
    for d in local.iter().filter(|d| d.is_dir()) {
        args.push(format!("-I{}", d.display()));
    }
    // A toolchain's own headers, as system headers, from folders named include a few levels down.
    let mut stack: Vec<(PathBuf, usize)> = toolchains.map(|t| vec![(t.to_path_buf(), 0)]).unwrap_or_default();
    let mut systems = 0;
    while let Some((d, depth)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else { continue };
        for e in entries.flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_dir())) {
            if e.file_name().to_string_lossy().eq_ignore_ascii_case("include") && systems < 8 {
                args.push("-isystem".into());
                args.push(e.path().display().to_string());
                systems += 1;
            } else if depth < 3 {
                stack.push((e.path(), depth + 1));
            }
        }
    }
    args.push(file.display().to_string());
    let out = Process::new(&clang)
        .args(&args)
        .env("PATH", own_dir_first(&clang))
        .cwd(dir)
        .timeout(Duration::from_secs(30))
        .stdout_cap(1 << 20)
        .stderr_cap(1 << 20)
        .label("the C syntax check")
        .run();
    let out = match out {
        Ok(o) => o,
        Err(e) => return Some(serde_json::json!({"checked": false, "why": format!("clang couldn't run: {}", e.message)})),
    };
    if out.success {
        return Some(serde_json::json!({"checked": true, "errors": []}));
    }
    syntax_report(file, &out.stderr_text())
}

/// The include folders a split's hybrid build gives its C (`/I` and `-I` in hybrid.json's
/// `extra_flags`), for a file in or under that split's folder: FDNY's builder wrote Genesis.dll's
/// C against Genesis3D's own headers, and the syntax check, which didn't know where they were,
/// checked nothing past `#include "Genesis.h"`.
fn hybrid_includes(dir: &Path) -> Vec<PathBuf> {
    let Some(record) = dir.ancestors().take(3).map(|d| d.join("hybrid.json")).find(|r| r.is_file()) else { return Vec::new() };
    let Ok(text) = std::fs::read_to_string(&record) else { return Vec::new() };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else { return Vec::new() };
    let flags: Vec<&str> = v["extra_flags"].as_array().into_iter().flatten().filter_map(|f| f.as_str()).collect();
    let base = record.parent().unwrap_or(dir);
    let mut out = Vec::new();
    let mut i = 0;
    while i < flags.len() {
        let f = flags[i];
        let path = if f == "/I" || f == "-I" {
            i += 1;
            flags.get(i).copied()
        } else {
            f.strip_prefix("/I").or_else(|| f.strip_prefix("-I")).filter(|p| !p.is_empty())
        };
        if let Some(p) = path {
            let p = Path::new(p.trim_matches('"'));
            out.push(if p.is_absolute() { p.to_path_buf() } else { base.join(p) });
        }
        i += 1;
    }
    out
}

/// [`c_syntax`]'s report from clang's diagnostics `text` for `file`: the errors in `file` itself
/// with the lines clang shows under each, or why nothing was checked.
fn syntax_report(file: &Path, text: &str) -> Option<serde_json::Value> {
    let name = file.file_name()?.to_string_lossy().to_ascii_lowercase();
    let mut errors: Vec<serde_json::Value> = Vec::new();
    let mut missing = None;
    let mut current: Option<(String, String, Vec<String>)> = None;
    let at = regex::Regex::new(r"^(.*?):(\d+):(\d+): (fatal error|error|warning|note): (.*)$").ok()?;
    let flush = |c: Option<(String, String, Vec<String>)>, errors: &mut Vec<serde_json::Value>| {
        if let Some((place, message, shown)) = c
            && errors.len() < SYNTAX_ERRORS
        {
            errors.push(serde_json::json!({"at": place, "message": message, "shown": shown.join("\n")}));
        }
    };
    for line in text.lines() {
        if let Some(c) = at.captures(line) {
            let in_file = Path::new(&c[1]).file_name().is_some_and(|n| n.to_string_lossy().to_ascii_lowercase() == name);
            let kind = &c[4];
            flush(current.take(), &mut errors);
            // A header it can't find stops clang: that's not checked, not an error in the C.
            if kind == "fatal error" && c[5].contains("file not found") {
                missing = Some(c[5].to_string());
                continue;
            }
            if kind.ends_with("error") && in_file {
                current = Some((format!("{}:{}:{}", file.file_name()?.to_string_lossy(), &c[2], &c[3]), c[5].to_string(), Vec::new()));
            }
        } else if let Some((_, _, shown)) = current.as_mut()
            && shown.len() < 4
            && !line.trim().is_empty()
            && !line.contains(" errors generated")
            && !line.contains(" error generated")
        {
            shown.push(line.to_string());
        }
    }
    flush(current.take(), &mut errors);
    if errors.is_empty() {
        let why = missing.map_or_else(
            || "clang stopped with errors outside this file".to_string(),
            |m| format!("clang couldn't find a header ({m}), so it checked nothing past it. It looks in the file's folder, include folders beside or above it, and a split's hybrid.json include flags (/I, given to native_reasm_hybrid as flags)"),
        );
        return Some(serde_json::json!({"checked": false, "why": why}));
    }
    Some(
        serde_json::json!({"checked": true, "errors": errors, "note": "Errors in this file's C or C++ as clang reads it (Microsoft's dialect; syntax only, no style). Fix the C itself; the original's compiler will refuse the same."}),
    )
}

#[cfg(test)]
mod syntax_tests {
    use super::*;

    /// Clang's errors in the file come with the lines it draws under them; a note, a warning and
    /// an error in another file don't count, and a missing header says nothing was checked.
    #[test]
    fn a_syntax_report_keeps_the_files_own_errors_with_their_picture() {
        let file = Path::new("D:/p/rebuild/match/m/src/drv.c");
        let text = "D:/p/rebuild/match/m/src/drv.c:147:21: error: expected expression\n  147 |     ip = (int *)(*((*int *)slot));\n      |                     ^\nD:/p/include/other.h:3:1: error: unknown type name 'x'\nsrc\\drv.c:150:5: warning: unused\n2 errors generated.\n";
        let r = syntax_report(file, text).unwrap();
        let errors = r["errors"].as_array().unwrap();
        assert_eq!(errors.len(), 1, "{r}");
        assert_eq!(errors[0]["at"], "drv.c:147:21");
        assert!(errors[0]["shown"].as_str().unwrap().contains("(*int *)") && errors[0]["shown"].as_str().unwrap().contains('^'));
        let missing = syntax_report(file, "D:/p/rebuild/match/m/src/drv.c:1:10: fatal error: 'windows.h' file not found\n").unwrap();
        assert_eq!(missing["checked"], false);
        assert!(missing["why"].as_str().unwrap().contains("windows.h"));
    }
}

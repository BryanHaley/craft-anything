//! The functions a rebuild's C, C++ and C# files define, read through the compilers' own syntax
//! trees: clang's AST dump for C and C++, Roslyn's syntax tree for C# (a small helper built once
//! with the installed .NET SDK, as [`crate::managed_run`]'s is). These languages have no keyword
//! that starts a definition (`static inline uint32_t *walk(…)` is one only when `{` follows), so
//! [`crate::accuracy::defined_functions`], which looks for `fn`/`func`/`def`/`function`, can't read
//! them. A file that can't be read (no clang, a missing header, a syntax error) is listed with why:
//! a function nobody could see isn't a missing one.

use craft_anything_evidence::ToolError;
use craft_anything_platform::process::{Process, native_path, nonzero_error};
use craft_anything_platform::sync::Mutex;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

const LISTER_CS: &str = include_str!("source_fns/Lister.cs");
const LISTER_CSPROJ: &str = include_str!("source_fns/Lister.csproj");
const BUILD_LIMIT: Duration = Duration::from_secs(600);

/// C and C++ source files, read through clang (headers are read as part of them).
pub const C_FAMILY: &[&str] = &["c", "cc", "cpp", "cxx", "c++"];
/// C# source files, read through Roslyn.
pub const CSHARP: &[&str] = &["cs"];

/// One function a file defines: its name as written, its file relative to app/, and its first and
/// last lines (1-based, the return type's line included).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceFn {
    pub name: String,
    pub file: String,
    pub first_line: u32,
    pub last_line: u32,
}

/// What reading a set of files found: the functions, and each file that couldn't be read with why.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SourceRead {
    pub functions: Vec<SourceFn>,
    /// `(file relative to app/, why)`.
    pub unread: Vec<(String, String)>,
}

impl SourceRead {
    pub fn is_unread(&self, file: &str) -> bool {
        self.unread.iter().any(|(f, _)| f == file)
    }
}

/// Whether a file is one these readers take (by extension).
pub fn reads(path: &Path) -> bool {
    let ext = path.extension().and_then(|x| x.to_str()).map(str::to_ascii_lowercase).unwrap_or_default();
    C_FAMILY.contains(&ext.as_str()) || CSHARP.contains(&ext.as_str())
}

/// The lines `first..=last` of `text` (1-based), the body of a function a reader found.
pub fn lines_of(text: &str, first: u32, last: u32) -> Option<String> {
    let lines: Vec<&str> = text.lines().collect();
    let (a, b) = (usize::try_from(first).ok()?.checked_sub(1)?, usize::try_from(last).ok()?.checked_sub(1)?);
    (a <= b).then(|| lines.get(a..=b).map(|l| l.join("\n"))).flatten()
}

/// Read the functions of `files` (C, C++ and C#, absolute paths under `app`), within `limit`.
/// `store` holds the C# helper once it's built.
pub fn read(app: &Path, files: &[PathBuf], store: &Path, limit: Duration, cancel: Arc<dyn Fn() -> bool + Send + Sync>) -> SourceRead {
    let deadline = Instant::now() + limit;
    let mut out = SourceRead::default();
    let ext = |p: &PathBuf| p.extension().and_then(|x| x.to_str()).map(str::to_ascii_lowercase).unwrap_or_default();
    let c: Vec<&PathBuf> = files.iter().filter(|p| C_FAMILY.contains(&ext(p).as_str())).collect();
    let cs: Vec<&PathBuf> = files.iter().filter(|p| CSHARP.contains(&ext(p).as_str())).collect();
    if !c.is_empty() {
        read_c_family(app, &c, deadline, cancel.clone(), &mut out);
    }
    if !cs.is_empty() {
        read_csharp(app, &cs, store, deadline, cancel, &mut out);
    }
    out
}

fn rel(app: &Path, p: &Path) -> String {
    p.strip_prefix(app).unwrap_or(p).to_string_lossy().replace('\\', "/")
}

fn read_c_family(app: &Path, files: &[&PathBuf], deadline: Instant, cancel: Arc<dyn Fn() -> bool + Send + Sync>, out: &mut SourceRead) {
    let Some(clang) = ["clang", "clang++"].iter().find_map(|c| craft_anything_platform::which::which(c)) else {
        for f in files {
            out.unread.push((rel(app, f), "clang isn't installed, and C and C++ functions are read through clang's syntax tree".into()));
        }
        return;
    };
    let db = compile_db(app);
    let includes = include_dirs(app);
    for file in files {
        let shown = rel(app, file);
        if cancel() || Instant::now() >= deadline {
            out.unread.push((shown, "the time for reading the source ran out".into()));
            continue;
        }
        let (cwd, mut args) = match db.as_ref().and_then(|d| d.flags_for(file)) {
            Some((dir, flags)) => (dir, flags),
            None => {
                let cxx = file.extension().is_some_and(|x| x != "c");
                let mut a = vec![if cxx { "-std=gnu++20".to_string() } else { "-std=gnu17".to_string() }];
                if cxx {
                    a.extend(["-x".to_string(), "c++".to_string()]);
                }
                a.extend(includes.iter().map(|d| format!("-I{}", native_path(d).to_string_lossy())));
                (app.to_path_buf(), a)
            }
        };
        args.extend(["-fsyntax-only", "-w", "-fno-color-diagnostics", "-Xclang", "-ast-dump"].map(String::from));
        let main = native_path(file).to_string_lossy().to_string();
        args.push(main.clone());
        let reader = Arc::new(Mutex::new(AstReader::new(&main)));
        let sink = reader.clone();
        let stop = cancel.clone();
        let ran = Process::new(&clang)
            .args(&args)
            .env("PATH", crate::lint::own_dir_first(&clang))
            .cwd(&cwd)
            .timeout(deadline.saturating_duration_since(Instant::now()))
            .stdout_cap(1 << 16)
            .stderr_cap(1 << 20)
            .on_stdout_line(move |l| {
                if let Ok(mut r) = sink.lock() {
                    r.line(l);
                }
            })
            .cancel_when(move || stop())
            .label("clang (reading the C/C++ source)")
            .run();
        match ran {
            Ok(o) if o.success => {
                let found = reader.lock().map(|mut r| r.finish()).unwrap_or_default();
                out.functions.extend(found.into_iter().map(|(name, first_line, last_line)| SourceFn { name, file: shown.clone(), first_line, last_line }));
            }
            Ok(o) => {
                let err = o.stderr_text();
                let why = err.lines().find(|l| l.contains("error")).unwrap_or_else(|| err.lines().next().unwrap_or("no output")).trim().to_string();
                out.unread.push((shown, format!("clang couldn't parse it: {}", why.chars().take(200).collect::<String>())));
            }
            Err(e) => out.unread.push((shown, format!("clang couldn't run: {}", e.message))),
        }
    }
}

/// Folders under app/ holding headers, for `-I` when there's no compile database.
fn include_dirs(app: &Path) -> Vec<PathBuf> {
    let mut dirs = std::collections::BTreeSet::new();
    let mut stack = vec![(app.to_path_buf(), 0u8)];
    let mut seen = 0usize;
    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            seen += 1;
            if seen > 20_000 {
                break;
            }
            let p = e.path();
            let name = e.file_name().to_string_lossy().to_ascii_lowercase();
            if p.is_dir() {
                if depth < 10 && !name.starts_with('.') && !["target", "node_modules", "build", "out", "obj", "bin"].contains(&name.as_str()) {
                    stack.push((p, depth + 1));
                }
            } else if ["h", "hh", "hpp", "hxx"].iter().any(|x| name.ends_with(&format!(".{x}"))) {
                dirs.insert(dir.clone());
            }
        }
    }
    dirs.into_iter().take(64).collect()
}

/// A project's compile_commands.json (CMake's or Bear's): the flags each file is compiled with.
struct CompileDb {
    entries: Vec<(PathBuf, PathBuf, Vec<String>)>,
}

fn compile_db(app: &Path) -> Option<CompileDb> {
    let path = crate::lint::compile_db(app)?.join("compile_commands.json");
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    let entries = v
        .as_array()?
        .iter()
        .filter_map(|e| {
            let dir = PathBuf::from(e.get("directory")?.as_str()?);
            let file = PathBuf::from(e.get("file")?.as_str()?);
            let file = if file.is_absolute() { file } else { dir.join(file) };
            let args: Vec<String> = match e.get("arguments").and_then(serde_json::Value::as_array) {
                Some(a) => a.iter().filter_map(|s| s.as_str().map(String::from)).collect(),
                None => command_words(e.get("command")?.as_str()?),
            };
            Some((dir, file, args))
        })
        .collect();
    Some(CompileDb { entries })
}

impl CompileDb {
    /// The folder to run in and the flags `file` is compiled with, without the compiler, its
    /// output, the file itself and dependency-file options.
    fn flags_for(&self, file: &Path) -> Option<(PathBuf, Vec<String>)> {
        let want = same_path_key(file);
        let (dir, entry_file, args) = self.entries.iter().find(|(_, f, _)| same_path_key(f) == want)?;
        let name = entry_file.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        let mut out = Vec::new();
        let mut words = args.iter().skip(1);
        while let Some(w) = words.next() {
            if matches!(w.as_str(), "-o" | "-MF" | "-MT" | "-MQ") {
                words.next();
                continue;
            }
            if w == "-c" || w.starts_with("-M") || w.ends_with(&name) && Path::new(w).file_name().is_some_and(|n| n.to_string_lossy() == name) {
                continue;
            }
            out.push(w.clone());
        }
        Some((dir.clone(), out))
    }
}

fn same_path_key(p: &Path) -> String {
    let s = p.to_string_lossy().replace('\\', "/");
    if cfg!(windows) { s.to_ascii_lowercase() } else { s }
}

/// A compile database's `command` string as words: quotes keep a word together.
fn command_words(command: &str) -> Vec<String> {
    let (mut words, mut word, mut quote, mut started) = (Vec::new(), String::new(), None::<char>, false);
    for c in command.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => word.push(c),
            None if c == '"' || c == '\'' => {
                quote = Some(c);
                started = true;
            }
            None if c.is_whitespace() => {
                if started {
                    words.push(std::mem::take(&mut word));
                    started = false;
                }
            }
            None => {
                word.push(c);
                started = true;
            }
        }
    }
    if started {
        words.push(word);
    }
    words
}

/// Reads clang's text AST dump (`-Xclang -ast-dump`) a line at a time and keeps the functions with
/// a body written in the main file. clang leaves a location's file out when it's the last one it
/// printed, and its line when that's unchanged too (`line:12:3`, `col:5`), in the order it prints
/// them: the range's start, its end, then the declaration's own location; so both are carried
/// forward. A macro's location is printed with its spelling after it (`… <Spelling=…>`), which
/// moves the carried file and line as well. Functions inside a lambda (its call operator) and
/// implicit ones (a defaulted copy constructor) are left out, and a template instantiated twice is
/// one function.
pub struct AstReader {
    main: String,
    file: Option<String>,
    line: u32,
    /// Open function declarations: their depth, and (name, first, last, has a body).
    open: Vec<(usize, String, u32, u32, bool)>,
    lambdas: Vec<usize>,
    found: Vec<(String, u32, u32)>,
}

const FUNCTION_KINDS: &[&str] = &["FunctionDecl", "CXXMethodDecl", "CXXConstructorDecl", "CXXDestructorDecl", "CXXConversionDecl", "CXXDeductionGuideDecl"];
/// Words clang prints before a declaration's name.
const DECL_FLAGS: &[&str] = &["implicit", "used", "referenced", "invalid", "constexpr", "consteval", "constinit", "hidden", "imported"];

impl AstReader {
    pub fn new(main: &str) -> AstReader {
        AstReader { main: same_path_key(Path::new(main)), file: None, line: 0, open: Vec::new(), lambdas: Vec::new(), found: Vec::new() }
    }

    pub fn line(&mut self, raw: &str) {
        let Some(depth) = raw.find(|c: char| c.is_ascii_alphabetic() || c == '<') else { return };
        let rest = raw.get(depth..).unwrap_or_default();
        let kind = rest.split_whitespace().next().unwrap_or_default();
        while self.open.last().is_some_and(|o| o.0 >= depth) {
            self.close();
        }
        while self.lambdas.last().is_some_and(|d| *d >= depth) {
            self.lambdas.pop();
        }
        if kind == "CompoundStmt"
            && let Some(top) = self.open.last_mut()
            && top.0 + 2 == depth
        {
            top.4 = true;
        }
        // Every node's locations move the carried file and line, whatever the node is.
        let (begin, end, after) = self.locations(rest);
        if kind == "LambdaExpr" {
            self.lambdas.push(depth);
        }
        if !FUNCTION_KINDS.contains(&kind) || !self.lambdas.is_empty() {
            return;
        }
        let Some((begin_file, first)) = begin else { return };
        if same_path_key(Path::new(&begin_file)) != self.main {
            return;
        }
        let mut implicit = false;
        let mut name = Vec::new();
        for w in after.split_whitespace() {
            if w.starts_with('\'') {
                break;
            }
            if DECL_FLAGS.contains(&w) {
                implicit |= w == "implicit";
                continue;
            }
            name.push(w);
        }
        let name = name.join(" ");
        if implicit || name.is_empty() || name.contains("(lambda") {
            return;
        }
        self.open.push((depth, name, first, end.unwrap_or(first), false));
    }

    fn close(&mut self) {
        if let Some((_, name, first, last, body)) = self.open.pop()
            && body
            && !self.found.iter().any(|(n, f, _)| *n == name && *f == first)
        {
            self.found.push((name, first, last));
        }
    }

    /// The functions found, in order.
    pub fn finish(&mut self) -> Vec<(String, u32, u32)> {
        while !self.open.is_empty() {
            self.close();
        }
        std::mem::take(&mut self.found)
    }

    /// A node line's range start (file and line), range end (line), and the text after its own
    /// location, updating the carried file and line as clang printed them.
    fn locations<'a>(&mut self, rest: &'a str) -> (Option<(String, u32)>, Option<u32>, &'a str) {
        let Some(open) = rest.find('<') else { return (None, None, "") };
        let Some((range, after_range)) = bracketed(rest.get(open..).unwrap_or_default()) else { return (None, None, "") };
        let parts = split_top(range);
        let mut begin = None;
        let mut end = None;
        for (i, part) in parts.iter().enumerate() {
            let here = self.location(part);
            if i == 0 {
                begin = here.map(|l| (self.file.clone().unwrap_or_default(), l));
            } else {
                end = here;
            }
        }
        if parts.len() == 1 {
            end = begin.as_ref().map(|b| b.1);
        }
        // The declaration's own location follows the range.
        let after = after_range.trim_start();
        let (loc, tail) = own_location(after);
        if !loc.is_empty() {
            self.location(loc);
        }
        (begin, end, tail)
    }

    /// Read one location (`file:L:C`, `line:L:C`, `col:C`, `<invalid sloc>`, each maybe followed
    /// by ` <Spelling=…>`), moving the carried file and line; its line, as printed first.
    fn location(&mut self, text: &str) -> Option<u32> {
        let (first, spelling) = match text.find(" <Spelling=") {
            Some(i) => (text.get(..i).unwrap_or_default(), text.get(i + " <Spelling=".len()..).map(|s| s.trim_end_matches('>'))),
            None => (text, None),
        };
        let line = self.one_location(first.trim());
        if let Some(s) = spelling {
            self.one_location(s.trim());
        }
        line
    }

    fn one_location(&mut self, t: &str) -> Option<u32> {
        // `<invalid sloc>` moves nothing; a pseudo-file (`<scratch space>:4:1`) is a file.
        if t.is_empty() || t.starts_with('<') && !t.contains(">:") {
            return None;
        }
        if let Some(c) = t.strip_prefix("col:") {
            return c.parse::<u32>().ok().map(|_| self.line);
        }
        if let Some(lc) = t.strip_prefix("line:") {
            let l = lc.split(':').next()?.parse::<u32>().ok()?;
            self.line = l;
            return Some(l);
        }
        // file:line:col, the file possibly with a drive letter or colons of its own.
        let mut it = t.rsplitn(3, ':');
        let (_col, line, file) = (it.next()?, it.next()?, it.next()?);
        let l = line.parse::<u32>().ok()?;
        self.file = Some(file.to_string());
        self.line = l;
        Some(l)
    }
}

/// `<…>` at the start of `s` with nested brackets: its inside, and what follows.
fn bracketed(s: &str) -> Option<(&str, &str)> {
    let mut depth = 0usize;
    for (i, c) in s.char_indices() {
        match c {
            '<' => depth += 1,
            '>' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some((s.get(1..i)?, s.get(i + 1..)?));
                }
            }
            _ => {}
        }
    }
    None
}

/// A range's parts, split at `, ` outside nested brackets.
fn split_top(s: &str) -> Vec<&str> {
    let (mut parts, mut depth, mut start) = (Vec::new(), 0usize, 0usize);
    let bytes = s.as_bytes();
    for (i, c) in s.char_indices() {
        match c {
            '<' => depth += 1,
            '>' => depth = depth.saturating_sub(1),
            ',' if depth == 0 && bytes.get(i + 1) == Some(&b' ') => {
                parts.push(s.get(start..i).unwrap_or_default());
                start = i + 2;
            }
            _ => {}
        }
    }
    parts.push(s.get(start..).unwrap_or_default());
    parts
}

/// A declaration's own location at the start of `s` (`line:5:5`, `col:3`, `<invalid sloc>`, or a
/// file's `path:5:5`, which may hold spaces), with a ` <Spelling=…>` after it, and the rest.
fn own_location(s: &str) -> (&str, &str) {
    let end = if s.starts_with('<') {
        // `<invalid sloc>`, or a pseudo-file with its line and column: `<scratch space>:4:1`.
        bracketed(s).map_or(s.len(), |(inner, after)| {
            let numbers = after.strip_prefix(':').map_or(0, |a| a.find(' ').unwrap_or(a.len()) + 1);
            inner.len() + 2 + numbers
        })
    } else if s.starts_with("line:") || s.starts_with("col:") {
        s.find(' ').unwrap_or(s.len())
    } else {
        // The first `:digits:digits` followed by a space or the end ends a file location.
        let b = s.as_bytes();
        let mut found = None;
        let mut i = 0;
        while i < b.len() {
            if b.get(i) == Some(&b':') {
                let d1 = b.get(i + 1..).map_or(0, |r| r.iter().take_while(|c| c.is_ascii_digit()).count());
                if d1 > 0 && b.get(i + 1 + d1) == Some(&b':') {
                    let d2 = b.get(i + 2 + d1..).map_or(0, |r| r.iter().take_while(|c| c.is_ascii_digit()).count());
                    let after = i + 2 + d1 + d2;
                    if d2 > 0 && (after >= b.len() || b.get(after) == Some(&b' ')) {
                        found = Some(after);
                        break;
                    }
                }
            }
            i += 1;
        }
        match found {
            Some(e) => e,
            None => return ("", s),
        }
    };
    let rest = s.get(end..).unwrap_or_default();
    let loc_end = match rest.strip_prefix(' ').filter(|r| r.starts_with("<Spelling=")).and_then(bracketed) {
        Some((inner, _)) => end + 1 + inner.len() + 2,
        None => end,
    };
    (s.get(..loc_end).unwrap_or(s), s.get(loc_end..).unwrap_or_default())
}

fn read_csharp(app: &Path, files: &[&PathBuf], store: &Path, deadline: Instant, cancel: Arc<dyn Fn() -> bool + Send + Sync>, out: &mut SourceRead) {
    let unread_all = |out: &mut SourceRead, why: String| {
        for f in files {
            out.unread.push((rel(app, f), why.clone()));
        }
    };
    let stop = cancel.clone();
    let dll = match lister(store, move || stop()) {
        Ok(d) => d,
        Err(e) => return unread_all(out, format!("the C# reader (Roslyn) couldn't be built: {}", e.message)),
    };
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let list = store.join("source-fns-lists").join(format!("{}-{n}.txt", std::process::id()));
    let text: String = files.iter().map(|f| format!("{}\n", f.display())).collect();
    if let Some(parent) = list.parent()
        && let Err(e) = std::fs::create_dir_all(parent).and_then(|()| std::fs::write(&list, text))
    {
        return unread_all(out, format!("couldn't write the file list for the C# reader: {e}"));
    }
    let ran = Process::new("dotnet")
        .arg(dll.as_os_str())
        .arg(list.as_os_str())
        .env("DOTNET_CLI_TELEMETRY_OPTOUT", "1")
        .env("DOTNET_NOLOGO", "1")
        .timeout(deadline.saturating_duration_since(Instant::now()))
        .stdout_cap(32 << 20)
        .cancel_when(move || cancel())
        .label("the C# reader (Roslyn)")
        .run();
    let _ = std::fs::remove_file(&list);
    let o = match ran {
        Ok(o) if o.success => o,
        Ok(o) => return unread_all(out, nonzero_error("the C# reader (Roslyn)", &o).message),
        Err(e) => return unread_all(out, format!("the C# reader couldn't run: {}", e.message)),
    };
    for line in o.stdout_text().lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        match cols.as_slice() {
            ["fn", path, name, first, last] => {
                if let (Ok(a), Ok(b)) = (first.parse(), last.parse()) {
                    out.functions.push(SourceFn { name: (*name).to_string(), file: rel(app, Path::new(path)), first_line: a, last_line: b });
                }
            }
            ["unread", path, why] => out.unread.push((rel(app, Path::new(path)), format!("Roslyn couldn't parse it: {why}"))),
            _ => {}
        }
    }
}

/// The C# lister, built once per SDK and source into `<store>/source-fns-cs/<hash>/`. The first
/// build restores Roslyn from NuGet, so it needs the network once.
fn lister(store: &Path, cancel: impl Fn() -> bool + Send + Sync + Clone + 'static) -> Result<PathBuf, ToolError> {
    let tfm = crate::managed_run::framework()?;
    let mut h = Sha256::new();
    h.update(LISTER_CS.as_bytes());
    h.update(LISTER_CSPROJ.as_bytes());
    h.update(tfm.as_bytes());
    let hash = hex::encode(h.finalize());
    let dir = store.join("source-fns-cs").join(hash.get(..16).unwrap_or(&hash));
    let dll = dir.join("out").join("Lister.dll");
    if dll.is_file() {
        return Ok(dll);
    }
    let src = dir.join("src");
    std::fs::create_dir_all(&src).map_err(|e| ToolError::io(src.display(), e))?;
    craft_anything_platform::fs::write_atomic(&src.join("Lister.cs"), LISTER_CS.as_bytes())?;
    craft_anything_platform::fs::write_atomic(&src.join("Lister.csproj"), LISTER_CSPROJ.replace("TFM", &tfm).as_bytes())?;
    let out = Process::new("dotnet")
        .args(["build", "-c", "Release", "--nologo", "-o"])
        .arg(dir.join("out").as_os_str())
        .arg(src.join("Lister.csproj").as_os_str())
        .cwd(&src)
        .env("DOTNET_CLI_TELEMETRY_OPTOUT", "1")
        .env("DOTNET_NOLOGO", "1")
        .env("DOTNET_SKIP_FIRST_TIME_EXPERIENCE", "1")
        .timeout(BUILD_LIMIT)
        .idle_timeout(Duration::from_secs(300))
        .stdout_cap(4 << 20)
        .cancel_when(cancel)
        .label("dotnet build (the C# reader)")
        .run()
        .map_err(|e| {
            e.with_remediation("Install the .NET SDK (6 or later) from dot.net; reading C# builds a small helper with it, restoring Roslyn from NuGet once.")
        })?;
    if !out.success || !dll.is_file() {
        return Err(nonzero_error("dotnet build (the C# reader; its first build restores Roslyn from NuGet)", &out));
    }
    Ok(dll)
}

#[cfg(test)]
#[path = "source_fns_tests.rs"]
mod tests;

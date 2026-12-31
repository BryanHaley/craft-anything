//! Running the original's compiler on what the decompiler wrote.

use crate::object::Object;
use craft_anything_platform::process::Process;
use rayon::prelude::*;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// How to run a compiler of the Visual C++ kind.
#[derive(Debug, Clone)]
pub struct Compiler {
    pub program: PathBuf,
    pub flags: Vec<String>,
    pub include: Vec<PathBuf>,
    /// Where sources and objects are put while compiling.
    pub work: PathBuf,
}

/// A source file that didn't compile: each message, with its line.
#[derive(Debug, Clone, Default)]
pub struct Failure {
    pub errors: Vec<(u32, String)>,
}

/// A source file to compile.
#[derive(Debug, Clone)]
pub struct Unit {
    pub text: String,
    /// C++ (else C).
    pub cpp: bool,
}

/// A header many C++ files start with, read by the compiler once.
#[derive(Debug)]
pub struct Header {
    dir: PathBuf,
}

/// Its name, and that of what the compiler made of it.
const HEADER: (&str, &str) = ("first.h", "first.pch");

impl Drop for Header {
    fn drop(&mut self) {
        // A folder left behind only costs space.
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

static NEXT: AtomicU64 = AtomicU64::new(0);

impl Compiler {
    /// Compile each unit; the results are in the same order.
    pub fn compile(&self, units: &[Unit]) -> Vec<Result<Object, Failure>> {
        self.compile_each(units, &|_, r| r)
    }

    /// Read `text` once, for all the files that start with it. Its errors when it has any.
    pub fn header(&self, text: &str) -> Result<Header, Failure> {
        let fail = |m: String| Failure { errors: vec![(0, m)] };
        let made = Header { dir: self.work.join(format!("h{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed))) };
        let write = |n: &str, t: &str| std::fs::write(made.dir.join(n), t).map_err(|e| fail(format!("{n}: {e}")));
        std::fs::create_dir_all(&made.dir).map_err(|e| fail(format!("{}: {e}", made.dir.display())))?;
        write(HEADER.0, text)?;
        write("first.cpp", &format!("#include \"{}\"\n", HEADER.0))?;
        let said = self.process(&made.dir, &[format!("/Yc{}", HEADER.0), format!("/Fp{}", HEADER.1), "first.cpp".into()]);
        // Its mistakes may be in what it includes.
        let errors = errors_of(&said, "");
        if !errors.is_empty() || !made.dir.join(HEADER.1).is_file() {
            return Err(if errors.is_empty() { fail(said.chars().take(400).collect()) } else { Failure { errors } });
        }
        Ok(made)
    }

    /// Compile each unit and make something of it at once, so not every object is held.
    pub fn compile_each<T: Send>(&self, units: &[Unit], f: &(dyn Fn(usize, Result<Object, Failure>) -> T + Sync)) -> Vec<T> {
        self.compile_after(None, units, f)
    }

    /// The same for units that all start with `header`, when there is one.
    pub fn compile_after<T: Send>(&self, header: Option<&Header>, units: &[Unit], f: &(dyn Fn(usize, Result<Object, Failure>) -> T + Sync)) -> Vec<T> {
        // The compiler waits for the disk about half the time.
        let threads = 2 * std::thread::available_parallelism().map_or(4, usize::from);
        let per = units.len().div_ceil(threads).clamp(1, 48);
        let go = || {
            units
                .par_chunks(per)
                .enumerate()
                .flat_map_iter(|(k, c)| self.run(header, c).into_iter().enumerate().map(|(i, r)| f(k * per + i, r)).collect::<Vec<_>>())
                .collect()
        };
        match rayon::ThreadPoolBuilder::new().num_threads(threads).build() {
            Ok(p) => p.install(go),
            Err(_) => go(),
        }
    }

    /// Run it in `dir`, and what it said.
    fn process(&self, dir: &Path, args: &[String]) -> String {
        let include: Vec<String> = self.include.iter().map(|p| p.display().to_string()).collect();
        let bin = self.program.parent().map(Path::to_path_buf).unwrap_or_default();
        let path = std::env::var("PATH").unwrap_or_default();
        let out = Process::new(&self.program)
            .args(["/nologo", "/c", "/w"])
            .args(&self.flags)
            .args(args)
            .cwd(dir)
            .env("INCLUDE", include.join(";"))
            .env("PATH", format!("{};{path}", bin.display()))
            // Some source sends an old compiler round and round.
            .timeout(Duration::from_secs(300))
            .stdout_cap(4 << 20)
            .run();
        match &out {
            Ok(o) => o.stdout_text(),
            Err(e) => format!("{}: {}", self.program.display(), e.message),
        }
    }

    fn run(&self, header: Option<&Header>, units: &[Unit]) -> Vec<Result<Object, Failure>> {
        let fail = |m: String| Err(Failure { errors: vec![(0, m)] });
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = self.work.join(format!("c{}-{id}", std::process::id()));
        if let Err(e) = std::fs::create_dir_all(&dir) {
            return units.iter().map(|_| fail(format!("{}: {e}", dir.display()))).collect();
        }
        let names: Vec<String> = units.iter().enumerate().map(|(i, u)| format!("u{i}.{}", if u.cpp { "cpp" } else { "c" })).collect();
        let mut args: Vec<String> = Vec::new();
        let mut before = String::new();
        if let Some(h) = header {
            let at = std::path::absolute(&h.dir).unwrap_or_else(|_| h.dir.clone());
            args.extend([format!("/Yu{}", HEADER.0), format!("/Fp{}", at.join(HEADER.1).display()), format!("/I{}", at.display())]);
            before = format!("#include \"{}\"\n#line 1\n", HEADER.0);
        }
        for (n, u) in names.iter().zip(units) {
            let text = if before.is_empty() { &u.text } else { &format!("{before}{}", u.text) };
            if let Err(e) = std::fs::write(dir.join(n), text) {
                return units.iter().map(|_| fail(format!("{n}: {e}"))).collect();
            }
        }
        args.extend(names);
        let text = self.process(&dir, &args);
        let res = (0..units.len())
            .map(|i| {
                let errors = errors_of(&text, &format!("u{i}."));
                if errors.is_empty()
                    && let Some(o) = std::fs::read(dir.join(format!("u{i}.obj"))).ok().and_then(Object::read)
                {
                    return Ok(o);
                }
                Err(Failure { errors: if errors.is_empty() { vec![(0, text.chars().take(400).collect())] } else { errors } })
            })
            .collect();
        // A folder left behind only costs space.
        let _ = std::fs::remove_dir_all(&dir);
        res
    }
}

/// The errors a listing gives for a file: `u0.cpp(12) : error C2065: ...`.
fn errors_of(text: &str, file: &str) -> Vec<(u32, String)> {
    text.lines()
        .filter(|l| (l.contains(" error C") || l.contains(" error D") || l.contains("fatal error")) && l.contains(file))
        .map(|l| {
            let rest = l.split_once(file).map_or("", |x| x.1);
            let line = rest.split_once('(').and_then(|x| x.1.split_once(')')).and_then(|x| x.0.parse().ok()).unwrap_or(0);
            let message = l.split_once("error").map_or(l, |x| x.1).trim();
            // Whose line it is, where that isn't known.
            let whose = l.split('(').next().and_then(|p| p.rsplit(['\\', '/']).next()).filter(|_| file.is_empty());
            (line, whose.map_or_else(|| message.to_string(), |w| format!("{w}: {message}")))
        })
        .collect()
}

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

static NEXT: AtomicU64 = AtomicU64::new(0);

impl Compiler {
    /// Compile each unit; the results are in the same order.
    pub fn compile(&self, units: &[Unit]) -> Vec<Result<Object, Failure>> {
        self.compile_each(units, &|_, r| r)
    }

    /// Compile each unit and make something of it at once, so not every object is held.
    pub fn compile_each<T: Send>(&self, units: &[Unit], f: &(dyn Fn(usize, Result<Object, Failure>) -> T + Sync)) -> Vec<T> {
        // The compiler waits for the disk about half the time.
        let threads = 2 * std::thread::available_parallelism().map_or(4, usize::from);
        let per = units.len().div_ceil(threads).clamp(1, 48);
        let go = || {
            units
                .par_chunks(per)
                .enumerate()
                .flat_map_iter(|(k, c)| self.run(c).into_iter().enumerate().map(|(i, r)| f(k * per + i, r)).collect::<Vec<_>>())
                .collect()
        };
        match rayon::ThreadPoolBuilder::new().num_threads(threads).build() {
            Ok(p) => p.install(go),
            Err(_) => go(),
        }
    }

    fn run(&self, units: &[Unit]) -> Vec<Result<Object, Failure>> {
        let fail = |m: String| Err(Failure { errors: vec![(0, m)] });
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = self.work.join(format!("c{}-{id}", std::process::id()));
        if let Err(e) = std::fs::create_dir_all(&dir) {
            return units.iter().map(|_| fail(format!("{}: {e}", dir.display()))).collect();
        }
        let names: Vec<String> = units.iter().enumerate().map(|(i, u)| format!("u{i}.{}", if u.cpp { "cpp" } else { "c" })).collect();
        for (n, u) in names.iter().zip(units) {
            if let Err(e) = std::fs::write(dir.join(n), &u.text) {
                return units.iter().map(|_| fail(format!("{n}: {e}"))).collect();
            }
        }
        let include: Vec<String> = self.include.iter().map(|p| p.display().to_string()).collect();
        let bin = self.program.parent().map(Path::to_path_buf).unwrap_or_default();
        let path = std::env::var("PATH").unwrap_or_default();
        let out = Process::new(&self.program)
            .args(["/nologo", "/c", "/w"])
            .args(&self.flags)
            .args(&names)
            .cwd(&dir)
            .env("INCLUDE", include.join(";"))
            .env("PATH", format!("{};{path}", bin.display()))
            // Some source sends an old compiler round and round.
            .timeout(Duration::from_secs(300))
            .stdout_cap(4 << 20)
            .run();
        let text = match &out {
            Ok(o) => o.stdout_text(),
            Err(e) => format!("{}: {}", self.program.display(), e.message),
        };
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
            let message = l.split_once("error").map_or(l, |x| x.1);
            (line, message.trim().to_string())
        })
        .collect()
}

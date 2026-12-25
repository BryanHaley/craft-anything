//! Running a compiler from a description of it: one JSON file for each version says what to start
//! and how its arguments go, so a new compiler needs no code here.

use craft_anything_platform::process::Process;
use crate::language::{Language, Late};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

/// A compiler's description. In its arguments `{root}`, `{dir}`, `{src}` and `{obj}` stand for
/// paths, `{stem}` for the source's name without its ending, `{dir_wsl}` and `{obj_wsl}` for the
/// paths as Linux has them, and `{flags}` for as many arguments as there are flags.
#[derive(Debug, Clone, Deserialize)]
pub struct Maker {
    pub id: String,
    #[serde(default)]
    pub family: String,
    #[serde(default)]
    pub version: String,
    /// As [`crate::pcode::processor`] names it.
    pub processor: String,
    #[serde(default)]
    pub platform: String,
    /// `windows`, or `wsl` for one that runs in Linux.
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub root: String,
    pub c: Option<Vec<String>>,
    pub cpp: Option<Vec<String>>,
    pub link: Option<Vec<String>>,
    /// Commands one after another, where one doesn't do it all.
    pub steps: Option<Vec<Vec<String>>>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub common_flags: Vec<String>,
    /// Its calling convention's name, when not its processor's usual one.
    pub abi: Option<String>,
    /// Why it must not be started: it needs a licence there is none for.
    pub held: Option<String>,
    /// Spells a whole number of eight bytes `__int64`.
    #[serde(default)]
    pub int64: bool,
}

#[derive(Debug, Clone)]
pub struct Unit {
    pub text: String,
    pub cpp: bool,
}

static NEXT: AtomicU32 = AtomicU32::new(0);

/// A Windows path as Linux beside it sees it.
fn linux(p: &Path) -> String {
    let s = p.display().to_string().replace('\\', "/");
    match s.split_once(":/") {
        Some((d, rest)) => format!("/mnt/{}/{rest}", d.to_ascii_lowercase()),
        None => s,
    }
}

fn quoted(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

impl Maker {
    pub fn read(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Its calling convention's name, when not its processor's usual one.
    pub fn convention(&self) -> Option<&str> {
        self.abi.as_deref().or(match (self.family.as_str(), self.processor.as_str()) {
            ("gcc" | "egcs" | "mingw-gcc", "x86") => Some("x86-gcc"),
            ("clang" | "mingw-clang", "x86") => Some("x86-clang"),
            _ => None,
        })
    }

    /// What this version does with these flags that the source has to follow.
    pub fn traits(&self, flags: &[String], l: Language) -> Language {
        let level = flags.iter().rev().find_map(|f| f.strip_prefix("-O")).unwrap_or("0");
        let version: Vec<u32> = self.version.split('.').map_while(|n| n.parse().ok()).collect();
        let since = |v: [u32; 2]| version[..] >= v[..];
        let strict = !matches!(level, "0" | "1" | "g") && !flags.iter().any(|f| f == "-fno-strict-aliasing");
        // Seen by compiling an early `return` against a wrapped body.
        let late = match level {
            "0" => Late::Never,
            _ if !since([3, 0]) => Late::Straight,
            "s" => Late::Never,
            _ if since([8, 0]) => Late::Always,
            _ => Late::Never,
        };
        let old = flags.iter().any(|f| f == "-ansi" || f.starts_with("-std=") && !f.contains("2x") && !f.contains("23"));
        let prefix = if self.processor == "x86" && self.family.starts_with("mingw") { "_" } else { "" };
        let front = match self.processor.as_str() {
            "x86" if self.family.ends_with("clang") => Some("static __attribute__((noinline)) "),
            "x86" if since([4, 5]) => Some("static __attribute__((noinline, noclone)) "),
            "x86" if since([3, 4]) => Some("static __attribute__((noinline)) "),
            _ => None,
        };
        match self.family.as_str() {
            // Each was seen by compiling two variables that have their addresses taken.
            "gcc" | "egcs" | "mingw-gcc" => Language { flat: level == "0", rising: level != "0" && since([4, 6]), late, turns: level != "0" && !since([4, 0]), next: !since([3, 0]), front: front.filter(|_| level != "0"), strict: strict && since([3, 0]), bare: (since([15, 0]) && !old).then_some(prefix), ..l },
            "clang" | "mingw-clang" => Language { flat: level == "0", rising: level != "0" && since([3, 4]), strict, front: front.filter(|_| level != "0"), ..l },
            _ => l,
        }
    }

    fn is_linux(&self) -> bool {
        self.host == "wsl"
    }

    fn fill(&self, a: &str, dir: &str) -> String {
        a.replace("{root}", &self.root.replace('\\', "/")).replace("{dir}", dir)
    }

    /// The commands that make one object.
    fn commands(&self, unit: &Unit, flags: &[String], dir: &Path, stem: &str) -> Option<Vec<Vec<String>>> {
        let one = if unit.cpp { self.cpp.as_ref().or(self.c.as_ref()) } else { self.c.as_ref().or(self.cpp.as_ref()) };
        let all = self.steps.clone().or_else(|| Some(vec![one?.clone()]))?;
        let here = if self.is_linux() { Self::apart(dir) } else { dir.display().to_string().replace('\\', "/") };
        let src = format!("{stem}.{}", if unit.cpp { "cpp" } else { "c" });
        let fill = |a: &String| {
            self.fill(a, &here)
                .replace("{src}", &src)
                .replace("{obj}", &format!("{stem}.o"))
                .replace("{stem}", stem)
                .replace("{dir_wsl}", &linux(dir))
                .replace("{obj_wsl}", &format!("{}/{stem}.o", linux(dir)))
                .replace("{flags}", &flags.join(" "))
        };
        Some(all.iter().map(|c| c.iter().flat_map(|a| if a == "{flags}" { flags.to_vec() } else { vec![fill(a)] }).collect()).collect())
    }

    /// Compile each on its own: an object's bytes, or what the compiler said.
    pub fn compile(&self, units: &[Unit], flags: &[String], work: &Path) -> Vec<Result<Vec<u8>, String>> {
        let dir = work.join(format!("m{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        let fail = |m: String| units.iter().map(|_| Err(m.clone())).collect::<Vec<_>>();
        if let Err(e) = std::fs::create_dir_all(&dir) {
            return fail(format!("{}: {e}", dir.display()));
        }
        if let Some(why) = &self.held {
            return fail(format!("{} is on hold: {why}", self.id));
        }
        // Folders are given as Windows has them.
        let flag = |f: &String| match f.strip_prefix("-I") {
            Some(d) if self.is_linux() => format!("-I{}", linux(Path::new(d))),
            _ => f.clone(),
        };
        let flags: Vec<String> = flags.iter().map(flag).collect();
        let mut commands = Vec::new();
        for (k, u) in units.iter().enumerate() {
            let name = format!("u{k}.{}", if u.cpp { "cpp" } else { "c" });
            if let Err(e) = std::fs::write(dir.join(&name), &u.text) {
                return fail(format!("{name}: {e}"));
            }
            let Some(c) = self.commands(u, &flags, &dir, &format!("u{k}")) else { return fail(format!("{} says no command", self.id)) };
            commands.push(c);
        }
        let said = if self.is_linux() { self.in_linux(&dir, &commands) } else { self.here(&dir, &commands) };
        let out = said
            .into_iter()
            .enumerate()
            .map(|(k, text)| std::fs::read(dir.join(format!("u{k}.o"))).map_err(|_| if text.is_empty() { "no object and no message".into() } else { text }))
            .collect();
        // A folder left behind only costs space.
        let _ = std::fs::remove_dir_all(&dir);
        out
    }

    /// Link objects into a program, or a shared library: what the linker said, when it made none.
    pub fn link(&self, objects: &[Vec<u8>], shared: bool, flags: &[String], work: &Path) -> Result<Vec<u8>, String> {
        let Some(line) = &self.link else { return Err("its description has no linker".into()) };
        let dir = work.join(format!("k{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let names: Vec<String> = (0..objects.len()).map(|k| format!("u{k}.o")).collect();
        for (n, o) in names.iter().zip(objects) {
            std::fs::write(dir.join(n), o).map_err(|e| e.to_string())?;
        }
        let here = if self.is_linux() { Self::apart(&dir) } else { dir.display().to_string().replace('\\', "/") };
        let mut args = Vec::new();
        for a in line {
            match a.as_str() {
                "{objs}" => args.extend(names.clone()),
                "{flags}" => args.extend(flags.iter().cloned()),
                a => args.push(self.fill(a, &here).replace("{out}", "uout.o")),
            }
        }
        if shared {
            // The compiler's driver comes first; what follows is the linker's.
            args.push(if self.id.starts_with("msvc") { "/LD".into() } else { "-shared".into() });
        }
        let commands = [vec![args]];
        let said = if self.is_linux() { self.in_linux(&dir, &commands) } else { self.here(&dir, &commands) };
        let out = std::fs::read(dir.join("uout.o")).map_err(|_| said.join("\n"));
        let _ = std::fs::remove_dir_all(&dir);
        out
    }

    fn here(&self, dir: &Path, commands: &[Vec<Vec<String>>]) -> Vec<String> {
        use rayon::prelude::*;
        let path = std::env::var("PATH").unwrap_or_default();
        let run = |c: &Vec<Vec<String>>| {
            let mut said = String::new();
            for a in c {
                let Some((program, args)) = a.split_first() else { continue };
                let mut p = Process::new(PathBuf::from(program)).args(args).cwd(dir).timeout(Duration::from_secs(120)).stdout_cap(1 << 20);
                for (k, v) in &self.env {
                    p = p.env(k, self.fill(v, &dir.display().to_string()).replace("{PATH}", &path));
                }
                match p.run() {
                    Ok(o) => {
                        said.push_str(&o.stdout_text());
                        said.push_str(&o.stderr_text());
                    }
                    Err(e) => said.push_str(&format!("{program}: {}", e.message)),
                }
            }
            said
        };
        commands.par_iter().map(run).collect()
    }

    /// All in one go: starting Linux takes longer than compiling. It's done in a folder of Linux's
    /// own, as old 32-bit programs can't read a file on a Windows drive.
    fn in_linux(&self, dir: &Path, commands: &[Vec<Vec<String>>]) -> Vec<String> {
        let own = Self::apart(dir);
        let mut script = format!("mkdir -p {own} && cp u* {own}/ && cd {own} || exit 1\n");
        for (k, v) in &self.env {
            script.push_str(&format!("export {k}=\"{}\"\n", self.fill(v, &own).replace("{PATH}", "$PATH")));
        }
        for (k, c) in commands.iter().enumerate() {
            let line: Vec<String> = c.iter().map(|a| a.iter().map(|x| quoted(x)).collect::<Vec<_>>().join(" ")).collect();
            script.push_str(&format!("({}) > u{k}.log 2>&1 &\n", line.join(" && ")));
            if k % 4 == 3 {
                script.push_str("wait\n");
            }
        }
        let back = quoted(&linux(dir));
        script.push_str(&format!("wait\ncp u*.log u*.o {back}/ 2>/dev/null\ncd /\nrm -rf {own}\n"));
        if let Err(e) = std::fs::write(dir.join("run.sh"), script) {
            return vec![e.to_string(); commands.len()];
        }
        let line = format!("cd {back} && nice sh run.sh");
        let ran = Process::new("wsl.exe").args(["-d", "Ubuntu-24.04", "--", "sh", "-c", &line]).cwd(dir).timeout(Duration::from_secs(600)).run();
        let trouble = ran.err().map(|e| e.message).unwrap_or_default();
        (0..commands.len())
            .map(|k| std::fs::read(dir.join(format!("u{k}.log"))).map_or_else(|_| trouble.clone(), |b| String::from_utf8_lossy(&b).into_owned()))
            .collect()
    }

    /// The Linux folder that stands for a Windows one while its files are compiled.
    fn apart(dir: &Path) -> String {
        format!("/tmp/craft-{}", dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default())
    }
}

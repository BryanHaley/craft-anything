//! Running a compiler from a description of it: one JSON file for each version says what to start
//! and how its arguments go, so a new compiler needs no code here.

use crate::language::{Habits, Language, Late, Own, PLAIN, Places, TO_SIX, TO_TEN, VISUAL};
use craft_anything_platform::process::Process;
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
    /// One command that compiles every source in `{dir}` at once, where starting it takes longer
    /// than that (a whole computer of the time, emulated). It writes `uN.o` and `uN.log`.
    pub all: Option<Vec<String>>,
    /// One command for many files, where starting it takes longer than compiling: their names go
    /// after it, and it makes each one's `.o` and `.log` itself. Linux only.
    pub batch: Option<Vec<String>>,
    /// Given many sources and no name for an object, it compiles them all and calls each object
    /// after its source: starting it takes longer than compiling.
    #[serde(default)]
    pub many: bool,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub common_flags: Vec<String>,
    /// Its calling convention's name, when not its processor's usual one.
    pub abi: Option<String>,
    /// When the first compiler of its line came out (GCC 13.1 for a 13.4 that stands for them all):
    /// nothing older can be from any of them. As [`crate::dated::Made::date`] is written.
    pub since: Option<String>,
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

/// The most time a command for every source takes.
const AT_ONCE: Duration = Duration::from_secs(45 * 60);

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

    /// Which Visual C++ it is, by the number before the point.
    pub fn visual(&self) -> Option<u32> {
        let rest = self.id.strip_prefix("msvc")?.trim_start_matches('-');
        rest.split('.').next()?.parse().ok()
    }

    /// The names its compiler keeps in one list ([`crate::language::Habits::names`]).
    fn names(&self) -> &'static [u16] {
        match self.visual() {
            Some(..=6) => TO_SIX,
            Some(7..=10) => TO_TEN,
            _ => &[],
        }
    }

    /// Its calling convention's name, when not its processor's usual one.
    pub fn convention(&self) -> Option<&str> {
        self.abi.as_deref().or(match (self.family.as_str(), self.processor.as_str()) {
            ("gcc" | "egcs" | "mingw-gcc", "x86") => Some("x86-gcc"),
            ("clang" | "mingw-clang", "x86") => Some("x86-clang"),
            ("msvc", "x86") => Some("x86-visual"),
            _ => None,
        })
    }

    /// What it does with these flags that tells what its code came from.
    pub fn habits(&self, processor: &str, flags: &[String]) -> Habits {
        if processor == crate::short::NAME {
            // Borland's `-O` only shortens jumps; what works on the whole function came with 3.0.
            let whole =
                |f: &String| if self.is_visual() { f.starts_with("/O") && !f.starts_with("/Od") } else { f.len() > 2 && f.starts_with("-O") && f != "-Od" };
            let alone = flags.iter().any(whole);
            let rereads = alone || flags.iter().any(|f| f == "-Z");
            let tails = flags.iter().any(|f| optimises(f));
            return Habits {
                leaves: true,
                last: true,
                merges: true,
                tests_last: !self.is_visual(),
                alone,
                tails,
                rereads,
                plain: !flags.iter().any(|f| optimises(f)),
                ..Habits::NONE
            };
        }
        let is = |n: &str| self.id.contains(n);
        let ido = self.family == "ido" || self.id.starts_with("ido");
        let visual = self.is_visual();
        let clang = is("clang");
        let gcc = is("gcc") || is("egcs") || self.id.starts_with("psyq") || self.id.starts_with("agbcc") || clang;
        let has = |l: &str| flags.iter().any(|f| f == l);
        let level = flags.iter().rev().find_map(|f| f.strip_prefix("-O")).unwrap_or("0");
        // Sony's kits have numbers of their own; the compiler in each says which it is.
        let own = [
            ("psyq_2", "2.6.3"),
            ("psyq3", "2.6.3"),
            ("psyq4.0", "2.7.2"),
            ("psyq4.1", "2.7.2"),
            ("psyq4.3", "2.8.0"),
            ("psyq4.4", "2.8.1"),
            ("psyq4.5", "2.91.66"),
            ("psyq4.6", "2.95.2"),
        ];
        let version = own.iter().find(|k| self.id.starts_with(k.0)).map_or(&*self.version, |k| k.1);
        let version: Vec<u32> = version.split('.').map_while(|n| n.parse().ok()).collect();
        let since = |v: [u32; 2]| version[..] >= v[..];
        let modern = has("-std=c23")
            || has("-std=gnu23")
            || has("-std=c2x")
            || has("-std=gnu2x")
            || since([15, 0]) && !has("-ansi") && !flags.iter().any(|f| f.starts_with("-std="));
        let x86 = processor == "x86";
        let places = match processor {
            _ if ido => Places::All,
            "mips" | "mipsel" | "mipsee" if gcc => Places::Up,
            // Seen by compiling two variables that have their addresses taken.
            _ if gcc && level != "0" && since(if clang { [3, 4] } else { [4, 6] }) => Places::Up,
            _ if gcc || self.family == "ads" => Places::Down,
            _ => Places::Unknown,
        };
        // Compiled small samples say so for each: GCC's later scheduler, as Sony had it.
        let last_store = match () {
            () if !(has("-O2") || has("-O3")) || !(self.id.starts_with("ee-gcc") || self.id.starts_with("psp-gcc")) => 0,
            () if self.id.starts_with("ee-gcc3") => 2,
            () => 1,
        };
        Habits {
            rereads: ido || !visual && !processor.starts_with("mips"),
            spares: ido,
            numbers: ido,
            last_store,
            turns: ido && !has("-O0") && !has("-O1") && flags.iter().any(|f| optimises(f)),
            spelled: ido && has("-O1"),
            leaves: !processor.starts_with("mips"),
            last: !gcc && processor != "x64" || clang || gcc && since([3, 0]),
            echoes: visual || clang,
            // Seen by compiling variables and arguments whose address is taken.
            rooms: self.family == "ads",
            // Seen by compiling the same condition written each way round.
            elses_first: self.family == "ads" && !self.id.contains("thumb"),
            second_first: self.family == "ads" && !self.id.contains("thumb"),
            counts: ido,
            places,
            scales: gcc && !is("clang") && places == Places::Up && !has("-O0"),
            plain: !flags.iter().any(|f| optimises(f)),
            names: self.names(),
            twice: self.convention() == Some("x86-visual"),
            takes: self.convention() == Some("x86-visual"),
            apart: if visual && self.visual() >= Some(7) { VISUAL.habits.apart } else { "" },
            tails: gcc && !has("-O0"),
            // Seen in small samples of each: 2.96 does it no more. x86 adds three at once, which hides it.
            regroups: gcc && !clang && !version.is_empty() && !since([2, 96]) && processor.starts_with("mips"),
            // Seen in small samples: a value kept in one variable is loaded into that one's register.
            again: gcc && !clang && !has("-O0") && processor.starts_with("mips"),
            reverses: gcc && level != "0" && (clang || level != "1" && (processor.starts_with("mips") || !since([4, 0]))),
            // Seen by compiling an early `return` against a wrapped body.
            late: match level {
                _ if !gcc || clang || level == "0" => Late::Never,
                _ if !since([3, 0]) => Late::Straight,
                "s" => Late::Never,
                _ if since([8, 0]) => Late::Always,
                _ => Late::Never,
            },
            reads_early: gcc && !matches!(level, "0" | "1" | "g" | "s") && (clang || since([4, 0])),
            signs: visual && processor == "powerpc64",
            strict: gcc && !matches!(level, "0" | "1" | "g") && (clang || since([3, 0])) && !has("-fno-strict-aliasing"),
            own: match self.convention() {
                Some("x86-gcc") => Own::Regparm,
                Some("x86-clang") => Own::Fastcall,
                _ => Own::Nothing,
            },
            front: match level {
                _ if !gcc || !(x86 || processor == "x64") || level == "0" => None,
                _ if !clang && since([4, 5]) => Some("static __attribute__((noinline, noclone)) "),
                _ if clang || since([3, 4]) => Some("static __attribute__((noinline)) "),
                _ => None,
            },
            alone: false,
            merges: false,
            tests_last: false,
            next: gcc && !clang && !since([3, 0]),
            // PowerPC code tells a function whose arguments aren't declared from one that takes just these.
            bare: (gcc && !clang && (modern || processor == "powerpc")).then_some(if x86 && self.family.starts_with("mingw") { "_" } else { "" }),
        }
    }

    /// How it takes C, for a processor's code.
    pub fn language(&self, processor: &str, flags: &[String]) -> Language {
        if processor == crate::short::NAME {
            return Language {
                long: "long",
                unsigned_long: "unsigned long",
                suffix: "L",
                byte: "char",
                short: true,
                far: flags.iter().any(|f| ["-mc", "-ml", "-mh", "/AC", "/AL", "/AH"].contains(&f.as_str())),
                habits: self.habits(processor, flags),
                ..PLAIN
            };
        }
        let visual = self.is_visual();
        let wide = matches!(processor, "x64" | "arm64") || processor == "powerpc64" && !visual;
        // Every GCC and Clang since 3 has a name for it.
        let size = match (visual, wide) {
            (true, true) => "unsigned __int64",
            (false, true) => "__SIZE_TYPE__",
            _ => "unsigned int",
        };
        let never = if visual {
            // Known since Visual C++ 6.
            if self.id.starts_with("msvc4") || self.id.starts_with("msvc5") { ("", "") } else { ("__declspec(noreturn) ", "") }
        } else if ["gcc", "clang", "agbcc"].iter().any(|n| self.id.contains(n)) {
            ("", " __attribute__((noreturn))")
        } else {
            ("", "")
        };
        // Others read whole words at any address.
        let aligns = !never.1.is_empty() && matches!(processor, "arm" | "thumb");
        // Not every one has it: those only say so.
        let ours = if never.1.is_empty() { "" } else { " __attribute__((visibility(\"hidden\")))" };
        if self.convention() == Some("x86-visual") {
            return Language { plus: false, never, habits: self.habits(processor, flags), ..VISUAL };
        }
        let plain = Language {
            size,
            never,
            attributes: never.1.contains("attribute"),
            moves: self.family == "ads" && flags.iter().any(|f| f.contains("/ropi")),
            aligns,
            ours,
            returns: self.family == "mpw",
            // Those whose own way with constructors, destructors and tables was looked at.
            both: self.cpp.is_some() && self.family == "ads",
            habits: self.habits(processor, flags),
            ..PLAIN
        };
        if self.int64 { Language { long: "__int64", unsigned_long: "unsigned __int64", suffix: "i64", ..plain } } else { plain }
    }

    fn is_visual(&self) -> bool {
        self.family == "msvc" || self.id.starts_with("msvc")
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

    /// Whether the compiler is given the source as it is, with nothing in front that takes comments out.
    fn bare(&self) -> bool {
        let first = self.steps.as_ref().and_then(|s| s.first()).and_then(|c| c.first());
        first.and_then(|p| p.rsplit(['/', '\\']).next()).is_some_and(|p| p.starts_with("cc1"))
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
        let at_once = self.all.as_ref();
        for (k, u) in units.iter().enumerate() {
            let name = format!("u{k}.{}", if u.cpp { "cpp" } else { "c" });
            let text = if self.bare() { older_comments(&u.text) } else { u.text.clone() };
            if let Err(e) = std::fs::write(dir.join(&name), text) {
                return fail(format!("{name}: {e}"));
            }
            if at_once.is_some() {
                continue;
            }
            let Some(c) = self.commands(u, &flags, &dir, &format!("u{k}")) else { return fail(format!("{} says no command", self.id)) };
            commands.push(c);
        }
        let said = match &self.batch {
            Some(b) if self.is_linux() => {
                // As many at a time as anything else is.
                let names: Vec<String> = (0..units.len()).map(|k| format!("u{k}")).collect();
                let one = |l: &[String]| {
                    let line = b.iter().map(|a| self.fill(a, &Self::apart(&dir)).replace("{flags}", &flags.join(" ")));
                    vec![line.chain(l.iter().cloned()).collect()]
                };
                self.in_linux(&dir, &names.chunks(units.len().div_ceil(3).max(1)).map(one).collect::<Vec<_>>(), true);
                names
                    .iter()
                    .map(|n| std::fs::read(dir.join(format!("{n}.log"))).map_or_else(|_| String::new(), |b| String::from_utf8_lossy(&b).into_owned()))
                    .collect()
            }
            _ if at_once.is_some() => at_once.map(|line| self.together(&dir, line, &flags, units.len())).unwrap_or_default(),
            _ if self.is_linux() => self.in_linux(&dir, &commands, true),
            _ => self.on_both(&dir, &commands),
        };
        let out = said
            .into_iter()
            .enumerate()
            .map(|(k, text)| std::fs::read(dir.join(format!("u{k}.o"))).map_err(|_| if text.is_empty() { "no object and no message".into() } else { text }))
            .collect();
        // A folder left behind only costs space.
        let _ = std::fs::remove_dir_all(&dir);
        out
    }

    /// Put objects in a static library, with the toolchain's own tool: Visual C++'s `LIB`, which its
    /// linker holds since version 7, or `ar`.
    pub fn archive(&self, objects: &[Vec<u8>], work: &Path) -> Result<Vec<u8>, String> {
        let first = self.link.as_ref().and_then(|l| l.first()).map(|a| self.fill(a, "")).ok_or("its description has no linker")?;
        let (folder, _) = first.rsplit_once('/').unwrap_or(("", &first));
        let dir = work.join(format!("a{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let names: Vec<String> = (0..objects.len()).map(|k| format!("u{k}.o")).collect();
        for (n, o) in names.iter().zip(objects) {
            std::fs::write(dir.join(n), o).map_err(|e| e.to_string())?;
        }
        let mut args: Vec<String> = if self.is_visual() {
            vec![format!("{folder}/lib.exe"), "/nologo".into(), "/out:uout.o".into()]
        } else {
            vec![if self.is_linux() { "ar".into() } else { format!("{folder}/ar.exe") }, "rcs".into(), "uout.o".into()]
        };
        args.extend(names);
        let commands = [vec![args]];
        let said = if self.is_linux() { self.in_linux(&dir, &commands, true) } else { self.here(&dir, &commands) };
        let out = std::fs::read(dir.join("uout.o")).map_err(|_| said.join("\n"));
        let _ = std::fs::remove_dir_all(&dir);
        out
    }

    /// Link objects into a program, or a shared library: what the linker said, when it made none.
    pub fn link(&self, objects: &[Vec<u8>], shared: bool, flags: &[String], more: &[String], work: &Path) -> Result<Vec<u8>, String> {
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
            if self.id.starts_with("msvc") {
                args.extend(["/DLL", "/NOENTRY", "/FORCE:UNRESOLVED"].map(String::from));
            } else if self.id.contains("mingw") {
                // A DLL says which library each thing it needs is in, so those are needed.
                args.push("-shared".into());
            } else {
                // What it needs of the system's is for whoever loads it to find.
                args.extend(["-shared", "-nostdlib"].map(String::from));
            }
        }
        args.extend(more.iter().cloned());
        let commands = [vec![args]];
        let said = if self.is_linux() { self.in_linux(&dir, &commands, true) } else { self.here(&dir, &commands) };
        let out = std::fs::read(dir.join("uout.o")).map_err(|_| said.join("\n"));
        let _ = std::fs::remove_dir_all(&dir);
        out
    }

    /// Run a Windows compiler whose last steps are done in Linux: those of all the files together, as
    /// going there takes longer than the steps.
    fn on_both(&self, dir: &Path, commands: &[Vec<Vec<String>>]) -> Vec<String> {
        let there = |c: &Vec<String>| c.first().is_some_and(|p| p == "wsl.exe");
        let split: Option<Vec<_>> = commands
            .iter()
            .map(|c| {
                let (first, last) = c.split_at(c.iter().position(there)?);
                // What comes before `--` says where.
                let last: Option<Vec<Vec<String>>> = last.iter().map(|l| Some(l[l.iter().position(|a| there(l) && a == "--")? + 1..].to_vec())).collect();
                Some((first.to_vec(), last?))
            })
            .collect();
        let Some(split) = split else { return self.in_one_go(dir, commands) };
        let (first, last): (Vec<_>, Vec<_>) = split.into_iter().unzip();
        let said = self.here(dir, &first);
        said.into_iter().zip(self.in_linux(dir, &last, false)).map(|(a, b)| a + &b).collect()
    }

    /// Compile many files with few commands where the compiler takes more than one source: starting
    /// it takes longer than compiling. What gave no object and of which nothing is said is compiled
    /// again by itself.
    fn in_one_go(&self, dir: &Path, commands: &[Vec<Vec<String>>]) -> Vec<String> {
        if commands.len() < 2 || joined(&commands[..1], &[0], self.many).is_none() {
            return self.here(dir, commands);
        }
        // Without a name for its object, a compiler calls it after its source.
        let done = |k: &usize| {
            let own = dir.join(format!("u{k}.o"));
            own.is_file() || std::fs::rename(dir.join(format!("u{k}.obj")), own).is_ok()
        };
        let mut said = vec![String::new(); commands.len()];
        let mut groups: Vec<Vec<usize>> = (0..commands.len()).collect::<Vec<_>>().chunks(100).map(<[usize]>::to_vec).collect();
        while !groups.is_empty() {
            let line = |g: &Vec<usize>| -> Option<Vec<Vec<String>>> {
                let all: Vec<Vec<Vec<String>>> = g.iter().map(|k| commands[*k].clone()).collect();
                if g.len() == 1 { all.into_iter().next() } else { Some(vec![joined(&all, g, self.many)?]) }
            };
            let Some(lines) = groups.iter().map(line).collect::<Option<Vec<_>>>() else { return self.here(dir, commands) };
            let texts = self.here(dir, &lines);
            let mut next = Vec::new();
            for (g, text) in groups.into_iter().zip(texts) {
                if let [k] = g[..] {
                    let _ = done(&k);
                    said[k] = text;
                    continue;
                }
                for (k, own) in of_each(&text) {
                    if g.contains(&k) {
                        said[k].push_str(&own);
                    }
                }
                let left: Vec<usize> = g.iter().copied().filter(|k| !done(k) && !said[*k].contains("rror")).collect();
                if left.len() == g.len() {
                    next.extend(left.into_iter().map(|k| vec![k]));
                    continue;
                }
                // One that breaks the compiler takes all after it along.
                let (first, rest) = left.split_at(left.len().min(1));
                next.extend([first, rest].into_iter().filter(|x| !x.is_empty()).map(<[usize]>::to_vec));
            }
            groups = next;
        }
        said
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

    /// Every source by one command.
    fn together(&self, dir: &Path, line: &[String], flags: &[String], count: usize) -> Vec<String> {
        let here = dir.display().to_string().replace('\\', "/");
        let mut all = Vec::new();
        for a in line {
            if a == "{flags}" {
                all.extend(flags.iter().cloned());
            } else {
                all.push(self.fill(a, &here));
            }
        }
        let Some((program, args)) = all.split_first() else { return vec!["an empty command".into(); count] };
        let ran = Process::new(PathBuf::from(program)).args(args).cwd(dir).timeout(AT_ONCE).stdout_cap(1 << 20).run();
        let trouble = match ran {
            Ok(o) => o.stdout_text() + &o.stderr_text(),
            Err(e) => e.message,
        };
        let said =
            |k: usize| std::fs::read(dir.join(format!("u{k}.log"))).map(|b| String::from_utf8_lossy(&b).into_owned()).ok().filter(|t| !t.trim().is_empty());
        (0..count).map(|k| said(k).unwrap_or_else(|| trouble.clone())).collect()
    }

    /// All in one go: starting Linux takes longer than compiling. It's done in a folder of Linux's
    /// own, as old 32-bit programs can't read a file on a Windows drive.
    fn in_linux(&self, dir: &Path, commands: &[Vec<Vec<String>>], own_env: bool) -> Vec<String> {
        let own = Self::apart(dir);
        let mut script = format!("mkdir -p {own} && cp u* {own}/ && cd {own} || exit 1\n");
        for (k, v) in self.env.iter().filter(|_| own_env) {
            script.push_str(&format!("export {k}=\"{}\"\n", self.fill(v, &own).replace("{PATH}", "$PATH")));
        }
        for (k, c) in commands.iter().enumerate() {
            let line: Vec<String> = c.iter().map(|a| a.iter().map(|x| quoted(x)).collect::<Vec<_>>().join(" ")).collect();
            script.push_str(&format!("({}) > u{k}.log 2>&1 &\n", line.join(" && ")));
            if k % 3 == 2 {
                script.push_str("wait\n");
            }
        }
        let back = quoted(&linux(dir));
        script.push_str(&format!("wait\ncp u*.log u*.o {back}/ 2>/dev/null\ncd /\nrm -rf {own}\n"));
        if let Err(e) = std::fs::write(dir.join("run.sh"), script) {
            return vec![e.to_string(); commands.len()];
        }
        let line = format!("cd {back} && {{ taskset -cp 0-2 $$ >/dev/null 2>&1; nice sh run.sh; }}");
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

/// Whether a flag turns optimisation on, in any of the ways compilers spell it.
fn optimises(flag: &str) -> bool {
    let f = flag.trim_start_matches(['-', '/']);
    let level = |l: &str| l.is_empty() || l.starts_with(['1', '2', '3', 's', 'z', 'x', 't', 'g', 'f']);
    match f.strip_prefix("optimize=") {
        Some(l) => l != "0",
        None => f == "opt" || f.strip_prefix(['O', 'o']).is_some_and(level),
    }
}

/// One command for what several do, each for the source of its number, when they're one of the
/// Windows compilers' that differ in nothing but their source and object.
pub fn joined(commands: &[Vec<Vec<String>>], numbers: &[usize], many: bool) -> Option<Vec<String>> {
    let mut whole: Option<Vec<String>> = None;
    let mut sources = Vec::new();
    for (c, number) in commands.iter().zip(numbers) {
        let [line] = c.as_slice() else { return None };
        let stem = format!("u{number}");
        let (object, source) = (format!("/Fo{stem}.o"), [format!("{stem}.c"), format!("{stem}.cpp")]);
        let mut rest = line.clone();
        let named = format!("{stem}.o");
        if let Some(k) = rest.windows(2).position(|w| many && w[0] == "-o" && w[1] == named) {
            rest.splice(k..k + 2, [object.clone()]);
        }
        let count = rest.len();
        rest.retain(|a| *a != object && !source.contains(a));
        if rest.len() + 2 != count || whole.as_ref().is_some_and(|w| *w != rest) {
            return None;
        }
        sources.extend(line.iter().find(|a| source.contains(a)).cloned());
        whole = Some(rest);
    }
    let mut whole = whole?;
    whole.extend(sources);
    Some(whole)
}

/// What a compiler given several sources says of each, by its number: most lines name the one
/// they're about. What doesn't is of the one named alone on a line before it, or after it with how
/// many mistakes there were.
pub fn of_each(said: &str) -> Vec<(usize, String)> {
    // `u12.cpp` in a line, and what's around it.
    let named = |l: &str| -> Option<(usize, bool, bool)> {
        l.match_indices('u').find_map(|(at, _)| {
            let apart = !l[..at].ends_with(|c: char| c.is_alphanumeric() || c == '_');
            let (stem, rest) = l[at + 1..].split_once('.').filter(|_| apart)?;
            let rest = rest.strip_prefix("cpp").or_else(|| rest.strip_prefix('c'))?;
            let first = l[..at].trim().is_empty();
            Some((stem.parse().ok()?, first && rest.trim().is_empty(), first && rest.starts_with(": ") && rest.contains(" error")))
        })
    };
    let mut out: BTreeMap<usize, String> = BTreeMap::new();
    let mut open = String::new();
    let mut of: Option<usize> = None;
    for l in said.lines() {
        let to = match named(l) {
            Some((k, _, true)) => {
                out.entry(k).or_default().push_str(&std::mem::take(&mut open));
                of = None;
                continue;
            }
            Some((k, true, _)) => {
                of = Some(k);
                out.entry(k).or_default();
                continue;
            }
            Some((k, ..)) => {
                of = Some(k);
                out.entry(k).or_default()
            }
            None => of.map_or(&mut open, |k| out.entry(k).or_default()),
        };
        to.push_str(l);
        to.push('\n');
    }
    out.into_iter().collect()
}

/// The same source for a compiler from before `//` started a comment in C.
fn older_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        // As far as a comment, a text or a character goes.
        let long = match c {
            '/' if rest.starts_with("//") => {
                rest = &rest[rest.find('\n').unwrap_or(rest.len())..];
                continue;
            }
            '/' if rest.starts_with("/*") => rest[2..].find("*/").map_or(rest.len(), |k| k + 4),
            '"' | '\'' => {
                let mut kept = false;
                let end = rest[1..].char_indices().find(|(_, x)| {
                    let ends = !kept && (*x == c || *x == '\n');
                    kept = !kept && *x == '\\';
                    ends
                });
                end.map_or(rest.len(), |(k, x)| 1 + k + x.len_utf8())
            }
            c => c.len_utf8(),
        };
        out.push_str(&rest[..long]);
        rest = &rest[long..];
    }
    out
}

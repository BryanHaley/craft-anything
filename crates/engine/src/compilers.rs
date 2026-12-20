//! Compilers on this computer, for instruction matching: found where people install them (the
//! engine store, folders the person gave, PATH, MSYS2, Visual Studio through vswhere, WSL), each
//! asked its version. Which programs are which compiler, and how a banner names a version, is the
//! catalogue's (`formats::toolchain::setup`). Every program run is bounded in time; nothing found
//! is taken on its name alone without saying so.

use crate::accuracy::FoundCompiler;
use craft_anything_formats::toolchain::setup;
use craft_anything_platform::process::{Cancel, Process};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Most programs asked their version in one search.
pub const MAX_PROGRAMS: usize = 96;
/// How long one program may take to say its version.
const VERSION_SECONDS: u64 = 20;
/// How long listing a WSL distribution's programs may take (starting it included).
const WSL_SECONDS: u64 = 60;
/// Most WSL distributions looked in.
const MAX_DISTROS: usize = 4;
/// Most entries read from one folder.
const MAX_ENTRIES: usize = 20_000;
/// The most of a banner kept.
const MAX_BANNER: usize = 400;

/// Where a program runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Runs {
    Host,
    /// In a WSL distribution, by its Linux path.
    Wsl(String),
}

impl Runs {
    pub fn name(&self) -> String {
        match self {
            Runs::Host => "host".into(),
            Runs::Wsl(d) => format!("wsl:{d}"),
        }
    }

    /// From a record's `runs_in`.
    pub fn parse(s: &str) -> Option<Runs> {
        match s {
            "host" => Some(Runs::Host),
            _ => s.strip_prefix("wsl:").filter(|d| valid_distro(d)).map(|d| Runs::Wsl(d.to_string())),
        }
    }

    /// The command line that runs `program` with `args` here.
    pub fn command(&self, program: &str, args: &[String]) -> Vec<String> {
        match self {
            Runs::Host => std::iter::once(program.to_string()).chain(args.iter().cloned()).collect(),
            Runs::Wsl(d) => ["wsl.exe", "-d", d, "--exec", program].iter().map(|s| s.to_string()).chain(args.iter().cloned()).collect(),
        }
    }
}

/// The processor a compiler's target is for: Microsoft's folder (`x86`, `x64`, `arm64`) or the
/// first part of a GNU triple (`mips-linux-gnu`, `i686-w64-mingw32`); none when it doesn't say.
pub fn target_processor(target: Option<&str>) -> Option<craft_anything_formats::binary::Arch> {
    let first = target?.split('-').next()?;
    craft_anything_formats::binary::Arch::from_name(first)
}

/// A distribution name as WSL prints it, nothing that could be read as another argument.
fn valid_distro(d: &str) -> bool {
    !d.is_empty() && d.len() <= 64 && d.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// A program that may be a compiler, before it's asked its version.
#[derive(Debug, Clone)]
struct Candidate {
    family: &'static str,
    program: String,
    runs: Runs,
    found_by: &'static str,
    target: Option<String>,
}

/// What a search is for and how far it may go.
pub struct Search<'a> {
    /// The families looked for; every family the catalogue knows when empty.
    pub families: Vec<String>,
    /// Folders the person gave (a WSL folder as `\\wsl.localhost\<distribution>\…`).
    pub folders: Vec<PathBuf>,
    /// Also look in WSL's distributions (Windows only).
    pub wsl: bool,
    /// Look only in `folders` (to check a folder the person gave).
    pub only_folders: bool,
    /// Craft Anything's engine store, where installed compilers are.
    pub store: &'a Path,
    pub deadline: Instant,
    pub cancel: Cancel,
}

/// What a search found, where it looked, and what it couldn't do.
#[derive(Debug, Default)]
pub struct Findings {
    pub found: Vec<FoundCompiler>,
    pub looked: Vec<String>,
    pub notes: Vec<String>,
}

/// Find compilers: the engine store, the folders given, PATH, MSYS2, Visual Studio (vswhere) and
/// WSL, in that order, then ask each its version. A program found twice is kept once, as first
/// found.
pub fn find(s: &Search<'_>) -> Findings {
    let families: Vec<&'static str> = setup::families().into_iter().filter(|f| s.families.is_empty() || s.families.iter().any(|w| w == f)).collect();
    let mut out = Findings::default();
    let mut cands: Vec<Candidate> = Vec::new();

    // Installed by Craft Anything.
    for c in craft_anything_engines::COMPILERS.iter().filter(|_| !s.only_folders) {
        if let Some(p) = craft_anything_engines::locate_compiler(c.id, s.store)
            && let Some(fam) = families.iter().find(|f| all_gets(f).iter().any(|g| g.download.as_deref() == Some(c.id)))
        {
            cands.push(Candidate { family: fam, program: p.display().to_string(), runs: Runs::Host, found_by: "store", target: None });
        }
    }
    if !s.only_folders {
        out.looked.push(format!("the engine store ({})", s.store.display()));
    }

    // Folders the person gave.
    for folder in &s.folders {
        let (runs, linux) = match wsl_folder(folder) {
            Some((d, l)) => (Runs::Wsl(d), Some(l)),
            None => (Runs::Host, None),
        };
        let before = cands.len();
        for dir in folder_and_bins(folder) {
            for name in names_in(&dir) {
                for fam in &families {
                    if let Some(target) = setup::name_is(fam, &name, false) {
                        let program = match &linux {
                            Some(l) => format!("{}/{}", linux_join(l, &rel_of(folder, &dir)), name),
                            None => dir.join(&name).display().to_string(),
                        };
                        cands.push(Candidate { family: fam, program, runs: runs.clone(), found_by: "given", target });
                    }
                }
            }
        }
        if cands.len() == before {
            out.notes
                .push(format!("{} holds no compiler program the catalogue knows (looked in it, its bin folders and the folders inside it)", folder.display()));
        }
        out.looked.push(format!("{} (given)", folder.display()));
    }

    // PATH.
    if let Some(path) = std::env::var_os("PATH").filter(|_| !s.only_folders) {
        for dir in std::env::split_paths(&path) {
            for name in names_in(&dir) {
                for fam in &families {
                    if let Some(target) = setup::name_is(fam, &name, true) {
                        cands.push(Candidate { family: fam, program: dir.join(&name).display().to_string(), runs: Runs::Host, found_by: "path", target });
                    }
                }
            }
        }
        out.looked.push("the folders on PATH".into());
    }

    if cfg!(windows) && !s.only_folders {
        // MSYS2's environments.
        let root = PathBuf::from(r"C:\msys64");
        if root.is_dir() {
            for env in ["mingw64", "mingw32", "ucrt64", "clang64", "clang32", "clangarm64"] {
                let dir = root.join(env).join("bin");
                for name in names_in(&dir) {
                    for fam in &families {
                        if let Some(target) = setup::name_is(fam, &name, true) {
                            cands.push(Candidate { family: fam, program: dir.join(&name).display().to_string(), runs: Runs::Host, found_by: "msys2", target });
                        }
                    }
                }
            }
            out.looked.push(format!("MSYS2 ({})", root.display()));
        }
        // Visual Studio's compilers.
        if families.contains(&"msvc") {
            match visual_studio_compilers(s) {
                Ok(found) => {
                    out.looked.push("Visual Studio's installations (vswhere)".into());
                    cands.extend(found);
                }
                Err(why) => out.notes.push(why),
            }
        }
        // WSL.
        if s.wsl {
            match wsl_compilers(s, &families) {
                Ok((found, distros)) => {
                    out.looked.extend(distros.iter().map(|d| format!("WSL {d} (/usr/bin, /usr/local/bin)")));
                    cands.extend(found);
                }
                Err(why) => out.notes.push(why),
            }
        }
    }

    // Each once, then asked its version.
    let mut seen = BTreeSet::new();
    cands.retain(|c| seen.insert((c.runs.name(), c.family, if cfg!(windows) { c.program.to_ascii_lowercase() } else { c.program.clone() })));
    if cands.len() > MAX_PROGRAMS {
        out.notes.push(format!("{} programs were found; only the first {MAX_PROGRAMS} were asked their version", cands.len()));
        cands.truncate(MAX_PROGRAMS);
    }
    for c in cands {
        if (s.cancel)() {
            out.notes.push("the search was stopped".into());
            break;
        }
        let left = s.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            out.notes.push(format!("the time ran out before {} was asked its version", c.program));
            out.found.push(found_without_version(&c, "not asked: the time ran out"));
            continue;
        }
        out.found.push(ask_version(&c, left.min(Duration::from_secs(VERSION_SECONDS)), &s.cancel));
    }
    out
}

/// Every `[[get]]` entry of a family, whatever version it's for.
fn all_gets(family: &str) -> Vec<&'static setup::GetCompiler> {
    craft_anything_formats::toolchain::catalogue().map(|c| c.get.iter().filter(|g| g.family == family).collect()).unwrap_or_default()
}

fn found_without_version(c: &Candidate, why: &str) -> FoundCompiler {
    FoundCompiler {
        family: c.family.to_string(),
        program: c.program.clone(),
        runs_in: c.runs.name(),
        found_by: c.found_by.to_string(),
        target: c.target.clone(),
        version: None,
        product: None,
        banner: why.to_string(),
        sameness: None,
    }
}

/// A compiler's program asked its version: what a search finds for it.
pub fn version_of(family: &'static str, program: &str, runs: Runs, found_by: &'static str, timeout: Duration, cancel: &Cancel) -> FoundCompiler {
    ask_version(&Candidate { family, program: program.to_string(), runs, found_by, target: None }, timeout, cancel)
}

/// Run a program to read its version.
fn ask_version(c: &Candidate, timeout: Duration, cancel: &Cancel) -> FoundCompiler {
    let Some(prog) = setup::program(c.family) else { return found_without_version(c, "the catalogue has no programs for it") };
    let argv = c.runs.command(&c.program, &prog.version_args);
    let cancel = cancel.clone();
    let run = Process::new(&argv[0])
        .args(&argv[1..])
        .cwd(std::env::temp_dir())
        .timeout(timeout)
        .stdout_cap(8 << 10)
        .stderr_cap(8 << 10)
        .cancel_when(move || cancel())
        .run();
    let banner = match run {
        Ok(out) => format!("{}\n{}", out.stdout_text(), out.stderr_text()),
        Err(e) => return found_without_version(c, &format!("couldn't be run: {}", e.message)),
    };
    let version = setup::version_from_banner(c.family, &banner);
    let product = match (c.family, &version) {
        ("msvc", Some(v)) => setup::msvc_product(v),
        _ => None,
    };
    let mut f = found_without_version(c, "");
    f.banner = short_banner(&banner, version.as_deref());
    f.product = product;
    f.version = version;
    f
}

/// The first lines of what it printed, the one with its version first (cl prints its usage before
/// its banner); when it named no version, said so.
fn short_banner(text: &str, version: Option<&str>) -> String {
    let named = version.is_some();
    let mut lines: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    if let Some(i) = version.and_then(|v| lines.iter().position(|l| l.contains(v))) {
        let l = lines.remove(i);
        lines.insert(0, l);
    }
    lines.truncate(3);
    let mut s = lines.join(" | ");
    if s.len() > MAX_BANNER {
        let mut cut = MAX_BANNER;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
        s.push('…');
    }
    match (named, s.is_empty()) {
        (true, _) => s,
        (false, true) => "it printed nothing when asked its version; only compiling with it can name it".into(),
        (false, false) => format!("{s} (no version in it)"),
    }
}

/// The file names in a folder (at most [`MAX_ENTRIES`]), nothing when it can't be read.
fn names_in(dir: &Path) -> Vec<String> {
    let Ok(rd) = std::fs::read_dir(dir) else { return Vec::new() };
    rd.flatten().take(MAX_ENTRIES).filter(|e| e.file_type().is_ok_and(|t| !t.is_dir())).filter_map(|e| e.file_name().into_string().ok()).collect()
}

/// A folder, its `bin` and `usr/bin`, and the same in each folder inside it.
fn folder_and_bins(folder: &Path) -> Vec<PathBuf> {
    let with_bins = |d: &Path| vec![d.to_path_buf(), d.join("bin"), d.join("usr").join("bin")];
    let mut out = with_bins(folder);
    if let Ok(rd) = std::fs::read_dir(folder) {
        let mut subs: Vec<PathBuf> = rd.flatten().take(MAX_ENTRIES).map(|e| e.path()).filter(|p| p.is_dir()).collect();
        subs.sort();
        for d in subs.iter().take(256) {
            out.extend(with_bins(d));
        }
    }
    out
}

/// `dir` relative to `folder`, with `/` between parts.
fn rel_of(folder: &Path, dir: &Path) -> String {
    dir.strip_prefix(folder).map(|r| r.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect::<Vec<_>>().join("/")).unwrap_or_default()
}

fn linux_join(base: &str, rel: &str) -> String {
    match (base.trim_end_matches('/'), rel) {
        (b, "") => b.to_string(),
        (b, r) => format!("{b}/{r}"),
    }
}

/// A WSL folder as Windows sees it (`\\wsl.localhost\Ubuntu-24.04\home\me`, `\\wsl$\…`): its
/// distribution and its Linux path.
pub fn wsl_folder(p: &Path) -> Option<(String, String)> {
    let s = p.to_string_lossy().replace('/', "\\");
    let lower = s.to_ascii_lowercase();
    let rest = ["\\\\wsl.localhost\\", "\\\\wsl$\\", "\\\\?\\unc\\wsl.localhost\\", "\\\\?\\unc\\wsl$\\"]
        .iter()
        .find_map(|pre| lower.starts_with(pre).then(|| &s[pre.len()..]))?;
    let (distro, path) = rest.split_once('\\').unwrap_or((rest, ""));
    if !valid_distro(distro) {
        return None;
    }
    Some((distro.to_string(), format!("/{}", path.trim_matches('\\').replace('\\', "/"))))
}

/// Visual Studio's C++ compilers, from vswhere's list of installations: each toolset's cl.exe for
/// each target, run on a 64-bit host when it has one.
fn visual_studio_compilers(s: &Search<'_>) -> Result<Vec<Candidate>, String> {
    let base = std::env::var_os("ProgramFiles(x86)").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Program Files (x86)"));
    let vswhere = base.join("Microsoft Visual Studio").join("Installer").join("vswhere.exe");
    if !vswhere.is_file() {
        return Err(format!(
            "Visual Studio's installer isn't on this computer ({} is missing), so no Visual Studio compiler was looked for",
            vswhere.display()
        ));
    }
    let left = s.deadline.saturating_duration_since(Instant::now()).min(Duration::from_secs(VERSION_SECONDS));
    let cancel = s.cancel.clone();
    let out = Process::new(&vswhere)
        .args(["-all", "-products", "*", "-prerelease", "-format", "json", "-utf8", "-nologo"])
        .timeout(left)
        .stdout_cap(1 << 20)
        .cancel_when(move || cancel())
        .run()
        .map_err(|e| format!("vswhere couldn't be run: {}", e.message))?;
    let list: serde_json::Value = serde_json::from_slice(&out.stdout).map_err(|e| format!("vswhere's answer isn't JSON: {e}"))?;
    let mut found = Vec::new();
    for inst in list.as_array().into_iter().flatten().take(16) {
        let Some(root) = inst.get("installationPath").and_then(|v| v.as_str()) else { continue };
        let tools = Path::new(root).join("VC").join("Tools").join("MSVC");
        let Ok(rd) = std::fs::read_dir(&tools) else { continue };
        let mut sets: Vec<PathBuf> = rd.flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect();
        sets.sort();
        for set in sets.iter().take(16) {
            let bin = set.join("bin");
            let host = ["Hostx64", "Hostx86"].iter().map(|h| bin.join(h)).find(|h| h.is_dir());
            let Some(host) = host else { continue };
            for target in ["x86", "x64", "arm64"] {
                let cl = host.join(target).join("cl.exe");
                if cl.is_file() {
                    found.push(Candidate {
                        family: "msvc",
                        program: cl.display().to_string(),
                        runs: Runs::Host,
                        found_by: "vswhere",
                        target: Some(target.into()),
                    });
                }
            }
        }
    }
    Ok(found)
}

/// WSL's distributions, from `wsl.exe -l -q` (which writes UTF-16).
fn wsl_distros(s: &Search<'_>) -> Result<Vec<String>, String> {
    let left = s.deadline.saturating_duration_since(Instant::now()).min(Duration::from_secs(VERSION_SECONDS));
    let cancel = s.cancel.clone();
    let out = Process::new("wsl.exe")
        .args(["-l", "-q"])
        .timeout(left)
        .stdout_cap(64 << 10)
        .cancel_when(move || cancel())
        .run()
        .map_err(|e| format!("WSL isn't here: {}", e.message))?;
    if !out.success {
        return Err(format!("WSL lists no distributions ({})", out.stderr_text().trim()));
    }
    Ok(utf16_or_utf8(&out.stdout)
        .lines()
        .map(|l| l.trim().trim_matches('\u{feff}').to_string())
        .filter(|d| valid_distro(d) && !d.starts_with("docker-desktop") && !d.starts_with("podman-machine"))
        .take(MAX_DISTROS)
        .collect())
}

/// A program in one of WSL's distributions (an assembler such as `mips-linux-gnu-as`): the
/// distribution and its Linux path, first found. `None` when WSL isn't here or none has it.
pub fn wsl_program(name: &str, timeout: Duration, cancel: &Cancel) -> Option<(String, String)> {
    if name.is_empty() || name.len() > 64 || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-+".contains(&b)) {
        return None;
    }
    let deadline = Instant::now() + timeout;
    let s = Search { families: Vec::new(), folders: Vec::new(), wsl: true, only_folders: false, store: Path::new(""), deadline, cancel: cancel.clone() };
    for distro in wsl_distros(&s).ok()? {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return None;
        }
        let c = cancel.clone();
        let out = Process::new("wsl.exe")
            // Retro68 (classic Mac 68k and PowerPC) builds its tools in ~/Retro68-build and leaves
            // them off PATH.
            .args(["-d", distro.as_str(), "--exec", "sh", "-c", &format!("PATH=\"$PATH:$HOME/Retro68-build/toolchain/bin\" command -v {name}")])
            .timeout(left.min(Duration::from_secs(WSL_SECONDS)))
            .stdout_cap(4 << 10)
            .cancel_when(move || c())
            .run()
            .ok()?;
        let path = out.stdout_text().trim().to_string();
        if out.success && path.starts_with('/') && !path.contains(char::is_whitespace) {
            return Some((distro, path));
        }
    }
    None
}

/// Text that is UTF-16LE when every other byte is zero, else UTF-8.
pub fn utf16_or_utf8(b: &[u8]) -> String {
    let looks16 = b.len() >= 2 && b.len().is_multiple_of(2) && b.iter().skip(1).step_by(2).filter(|&&x| x == 0).count() * 2 >= b.len() / 2;
    if looks16 {
        let units: Vec<u16> = b.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(b).into_owned()
    }
}

/// Compilers in each WSL distribution's /usr/bin and /usr/local/bin.
fn wsl_compilers(s: &Search<'_>, families: &[&'static str]) -> Result<(Vec<Candidate>, Vec<String>), String> {
    let distros = wsl_distros(s)?;
    let mut found = Vec::new();
    for d in &distros {
        let left = s.deadline.saturating_duration_since(Instant::now()).min(Duration::from_secs(WSL_SECONDS));
        if left.is_zero() {
            break;
        }
        let cancel = s.cancel.clone();
        let out = Process::new("wsl.exe")
            .args(["-d", d, "--exec", "find", "/usr/bin", "/usr/local/bin", "-maxdepth", "1", "-print"])
            .timeout(left)
            .stdout_cap(4 << 20)
            .cancel_when(move || cancel())
            .run();
        let Ok(out) = out else { continue };
        for line in out.stdout_text().lines().take(MAX_ENTRIES) {
            let Some((_, name)) = line.rsplit_once('/') else { continue };
            for fam in families {
                if let Some(target) = setup::name_is(fam, name, true) {
                    found.push(Candidate { family: fam, program: line.to_string(), runs: Runs::Wsl(d.clone()), found_by: "wsl", target });
                }
            }
        }
    }
    Ok((found, distros))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_wsl_folder_names_its_distribution_and_linux_path() {
        assert_eq!(wsl_folder(Path::new(r"\\wsl.localhost\Ubuntu-24.04\home\me\agbcc\bin")), Some(("Ubuntu-24.04".into(), "/home/me/agbcc/bin".into())));
        assert_eq!(wsl_folder(Path::new(r"\\wsl$\Debian\opt\")), Some(("Debian".into(), "/opt".into())));
        assert_eq!(wsl_folder(Path::new(r"\\wsl.localhost\Ubuntu")), Some(("Ubuntu".into(), "/".into())));
        assert_eq!(wsl_folder(Path::new(r"D:\Projects\x")), None);
        assert_eq!(wsl_folder(Path::new(r"\\wsl.localhost\-d evil\x")), None, "a name that would be read as an option isn't one");
    }

    #[test]
    fn wsls_utf16_list_reads_as_text() {
        let bytes: Vec<u8> = "Ubuntu-24.04\r\nDebian\r\n".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(utf16_or_utf8(&bytes).lines().map(str::trim).collect::<Vec<_>>(), ["Ubuntu-24.04", "Debian"]);
        assert_eq!(utf16_or_utf8(b"plain"), "plain");
    }

    /// A folder given is searched with its bin folders and the folders inside it, and only the
    /// catalogue's names are taken, IDO's `cc` included; a folder with none says so.
    #[test]
    fn a_given_folder_finds_its_compilers_and_an_empty_one_says_so() {
        let d = tempfile::tempdir().unwrap();
        let cw = d.path().join("GC").join("1.2.5");
        std::fs::create_dir_all(&cw).unwrap();
        std::fs::write(cw.join("mwcceppc.exe"), b"").unwrap();
        std::fs::write(cw.join("mwldeppc.exe"), b"").unwrap();
        let ido = d.path().join("ido").join("bin");
        std::fs::create_dir_all(&ido).unwrap();
        std::fs::write(ido.join("cc"), b"").unwrap();
        let empty = tempfile::tempdir().unwrap();
        let s = Search {
            families: vec!["codewarrior".into(), "ido".into()],
            folders: vec![d.path().join("GC").join("1.2.5"), d.path().join("ido"), empty.path().to_path_buf()],
            wsl: false,
            only_folders: true,
            store: empty.path(),
            // No time to run them: they're listed, not asked.
            deadline: Instant::now(),
            cancel: std::sync::Arc::new(|| false),
        };
        let f = find(&s);
        let given: Vec<(&str, bool)> = f
            .found
            .iter()
            .filter(|c| c.found_by == "given")
            .map(|c| (c.family.as_str(), c.program.ends_with("mwcceppc.exe") || c.program.ends_with("cc")))
            .collect();
        assert_eq!(given, [("codewarrior", true), ("ido", true)]);
        assert!(f.found.iter().all(|c| c.version.is_none() && c.banner.contains("time ran out")), "nothing claims a version it wasn't asked for");
        assert!(f.notes.iter().any(|n| n.contains(&empty.path().display().to_string()) && n.contains("no compiler")));
    }

    /// A program that prints no version is kept, said to be unnamed, never given one.
    #[test]
    fn a_banner_without_a_version_says_so() {
        assert!(short_banner("", None).contains("only compiling with it"));
        assert!(short_banner("p.c\n", None).ends_with("(no version in it)"));
        let cl = "usage: cl [ option... ]\nMicrosoft (R) C/C++ Optimizing Compiler Version 19.29.30139 for x86";
        assert!(short_banner(cl, Some("19.29.30139")).starts_with("Microsoft"), "the line with the version comes first");
    }
}

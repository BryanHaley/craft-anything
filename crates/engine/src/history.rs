//! A project's history: a git repository in the project folder that keeps app/ and scratch/, with
//! a snapshot before each risky step (a build command, a write that drops most of a file) and at
//! the end of each builder turn, so a file a script or a write broke comes back in one call
//! (`build_file_restore`). On unless `[build] history = false`; it needs git on the computer, and
//! without it (or where the folder already belongs to another repository) it does nothing.

use crate::workspace::Workspace;
use craft_anything_evidence::ToolError;
use craft_anything_platform::process::Process;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Folders a build makes or downloads: never kept.
const BUILD_DIRS: &[&str] = &[
    "target/",
    "node_modules/",
    "dist/",
    "build/",
    "out/",
    "obj/",
    ".godot/",
    "Library/",
    "Temp/",
    "Logs/",
    "Binaries/",
    "Intermediate/",
    "DerivedDataCache/",
    "Saved/",
    "__pycache__/",
    ".venv/",
    "venv/",
    ".next/",
    ".vite/",
];
/// A file bigger than this isn't kept (a disk image, a capture), so snapshots stay small.
const MAX_FILE: u64 = 20 << 20;
/// The most files looked at for size per snapshot.
const MAX_SCAN: usize = 50_000;
/// Every git call ends within this.
const GIT_LIMIT: Duration = Duration::from_secs(120);
/// Marks a repository this module made, so it never commits to the person's own.
const OURS: &str = "craft-anything-history";

/// One snapshot of the project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub id: String,
    pub when: String,
    pub why: String,
}

/// Why there's no history for a project.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Off {
    /// `[build] history = false`.
    TurnedOff,
    /// The app is the project folder itself: the person's own files, which may have their own.
    AppInPlace,
    /// The project folder is already in a git repository that isn't ours.
    OtherRepository,
    /// git isn't installed, or failed.
    NoGit,
}

impl Off {
    pub fn words(self) -> &'static str {
        match self {
            Off::TurnedOff => "the project history is turned off in Settings ([build] history)",
            Off::AppInPlace => "the app is the project folder itself, so Craft Anything keeps no history of it",
            Off::OtherRepository => "the project folder is in another git repository, which Craft Anything doesn't commit to",
            Off::NoGit => "git isn't installed (or didn't work), so there's no project history",
        }
    }
}

fn git(root: &Path) -> Process {
    Process::new("git")
        .args([
            "-c",
            "core.hooksPath=",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.autocrlf=false",
            "-c",
            "core.safecrlf=false",
            "-c",
            "user.name=Craft Anything",
            "-c",
            "user.email=history@craft-anything.invalid",
        ])
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .cwd(root)
        .timeout(GIT_LIMIT)
        .stdout_cap(8 << 20)
        .stderr_cap(1 << 20)
        .label("git (project history)")
}

fn run(root: &Path, args: &[&str]) -> Result<String, ToolError> {
    let out = git(root).args(args).run()?;
    if !out.success {
        return Err(ToolError::unsupported(format!("git {} failed: {}", args.first().copied().unwrap_or(""), out.stderr_text().trim())));
    }
    Ok(out.stdout_text())
}

/// Make `dir` a git repository (an OS project's rebuild/).
pub(crate) fn init_repo(dir: &Path) -> Result<(), ToolError> {
    run(dir, &["init", "-q"]).map(|_| ())
}

/// The project's history repository, made the first time it's needed.
fn ready(ws: &Workspace, enabled: bool) -> Result<PathBuf, Off> {
    if !enabled {
        return Err(Off::TurnedOff);
    }
    if ws.manifest.app_in_root {
        return Err(Off::AppInPlace);
    }
    let root = ws.root.clone();
    if root.join(".git").exists() {
        let ours = run(&root, &["config", "--local", "--get", &format!("{OURS}.enabled")]).map(|s| s.trim() == "true").unwrap_or(false);
        return if ours { Ok(root) } else { Err(Off::OtherRepository) };
    }
    // Inside someone's repository (a projects folder under git): leave it alone.
    if run(&root, &["rev-parse", "--show-toplevel"]).is_ok() {
        return Err(Off::OtherRepository);
    }
    run(&root, &["init", "-q"]).map_err(|_| Off::NoGit)?;
    run(&root, &["config", "--local", &format!("{OURS}.enabled"), "true"]).map_err(|_| Off::NoGit)?;
    Ok(root)
}

/// What's kept: app/ and scratch/, without build output or big files. Written each snapshot, as
/// the big files change.
fn write_excludes(ws: &Workspace, root: &Path) {
    // The app's folder as the repository names it (app/, or an OS project's rebuild/).
    let app = ws.app_dir().strip_prefix(root).map(|r| r.to_string_lossy().replace('\\', "/")).unwrap_or_else(|_| "app".into());
    let mut lines = vec![format!("# Written by Craft Anything: the history keeps {app}/ and scratch/."), "/*".into(), format!("!/{app}/"), "!/scratch/".into()];
    // Craft Anything's own records in scratch/craft/ are not the builder's to bring back.
    lines.push(format!("/scratch/{}/", crate::workspace::RECORDS));
    lines.extend(BUILD_DIRS.iter().map(|d| (*d).to_string()));
    // An app with its own repository (started from the person's, or an OS project's rebuild/) is
    // theirs: keep only scratch/.
    if ws.app_dir().join(".git").exists() {
        lines.push(format!("/{app}/"));
    }
    let mut seen = 0usize;
    for dir in [ws.app_dir(), ws.scratch_dir()] {
        big_files(root, &dir, &mut lines, &mut seen);
    }
    let info = root.join(".git").join("info");
    let _ = std::fs::create_dir_all(&info);
    let _ = craft_anything_platform::fs::write_atomic(&info.join("exclude"), lines.join("\n").as_bytes());
}

fn big_files(root: &Path, dir: &Path, lines: &mut Vec<String>, seen: &mut usize) {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else { continue };
        for e in entries.flatten() {
            *seen += 1;
            if *seen > MAX_SCAN {
                return;
            }
            let p = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            let Ok(meta) = e.metadata() else { continue };
            if meta.is_dir() {
                if name != ".git" && !BUILD_DIRS.iter().any(|b| b.trim_end_matches('/') == name) {
                    stack.push(p);
                }
            } else if meta.len() > MAX_FILE
                && let Ok(rel) = p.strip_prefix(root)
            {
                lines.push(format!("/{}", rel.to_string_lossy().replace('\\', "/")));
            }
        }
    }
}

/// Take a snapshot when anything changed since the last. `Ok(None)`: nothing changed. A project
/// without history says why as [`Off`] (never an error the build has to handle).
pub fn snapshot(ws: &Workspace, enabled: bool, why: &str) -> Result<Option<Snapshot>, Off> {
    let root = ready(ws, enabled)?;
    write_excludes(ws, &root);
    run(&root, &["add", "-A"]).map_err(|_| Off::NoGit)?;
    let staged = run(&root, &["status", "--porcelain"]).map_err(|_| Off::NoGit)?;
    if staged.trim().is_empty() {
        return Ok(None);
    }
    let message: String = why.chars().take(200).collect();
    run(&root, &["commit", "-q", "--no-verify", "-m", &message]).map_err(|_| Off::NoGit)?;
    Ok(latest(&root, None).into_iter().next())
}

fn latest(root: &Path, path: Option<&str>) -> Vec<Snapshot> {
    let mut args = vec!["log", "-n", "10", "--format=%h%x09%cI%x09%s"];
    if let Some(p) = path {
        args.extend(["--", p]);
    }
    run(root, &args)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let mut it = l.splitn(3, '\t');
            Some(Snapshot { id: it.next()?.to_string(), when: it.next()?.to_string(), why: it.next().unwrap_or_default().to_string() })
        })
        .collect()
}

/// The last snapshots that changed `rel` (a project path such as `app/src/main.rs`), newest first.
pub fn snapshots_of(ws: &Workspace, enabled: bool, rel: &str) -> Result<Vec<Snapshot>, Off> {
    let root = ready(ws, enabled)?;
    Ok(latest(&root, Some(rel)))
}

/// `rel`'s contents in snapshot `id`, or in the newest snapshot where they differ from `current`.
pub fn contents(ws: &Workspace, enabled: bool, rel: &str, id: Option<&str>, current: Option<&[u8]>) -> Result<Option<(Snapshot, Vec<u8>)>, Off> {
    let root = ready(ws, enabled)?;
    let candidates: Vec<Snapshot> = match id {
        Some(id) => vec![Snapshot { id: id.to_string(), when: String::new(), why: String::new() }],
        None => latest(&root, Some(rel)),
    };
    for snap in candidates {
        let spec = format!("{}:{rel}", snap.id);
        let Ok(out) = git(&root).args(["show", spec.as_str()]).stdout_cap(64 << 20).run() else { continue };
        if out.success && (id.is_some() || current != Some(out.stdout.as_slice())) {
            return Ok(Some((snap, out.stdout)));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::TargetRef;

    fn has_git() -> bool {
        Process::new("git").arg("--version").timeout(Duration::from_secs(20)).run().is_ok_and(|o| o.success)
    }

    #[test]
    fn snapshots_keep_app_and_scratch_and_bring_a_file_back() {
        if !has_git() {
            eprintln!("git isn't installed: skipped");
            return;
        }
        let d = tempfile::tempdir().unwrap();
        let ws = Workspace::create(d.path(), "Notes", "A notes app", TargetRef::None).unwrap();
        assert_eq!(snapshot(&ws, false, "x"), Err(Off::TurnedOff));
        std::fs::create_dir_all(ws.app_dir().join("src")).unwrap();
        std::fs::create_dir_all(ws.app_dir().join("target")).unwrap();
        std::fs::create_dir_all(ws.scratch_dir()).unwrap();
        std::fs::write(ws.app_dir().join("src").join("main.rs"), "fn main() {}\n").unwrap();
        std::fs::write(ws.app_dir().join("target").join("big.bin"), "build output").unwrap();
        std::fs::write(ws.scratch_dir().join("FACTS.md"), "- magic 0x10203040\n").unwrap();
        let first = snapshot(&ws, true, "Before running: cargo build").unwrap().unwrap();
        assert_eq!(first.why, "Before running: cargo build");
        assert_eq!(snapshot(&ws, true, "again").unwrap(), None, "nothing changed");
        let files = run(&ws.root, &["ls-files"]).unwrap();
        assert!(files.contains("rebuild/src/main.rs") && files.contains("scratch/FACTS.md"), "{files}");
        assert!(!files.contains("scratch/craft"), "the records stay out: {files}");
        assert!(!files.contains("target") && !files.contains("craft.json"), "build output and the project's records stay out: {files}");
        // A script breaks the file; the snapshot brings it back.
        let main = ws.app_dir().join("src").join("main.rs");
        std::fs::write(&main, "fn main*) {}\n").unwrap();
        let (snap, bytes) = contents(&ws, true, "rebuild/src/main.rs", None, Some(b"fn main*) {}\n")).unwrap().unwrap();
        assert_eq!((snap.id, bytes.as_slice()), (first.id.clone(), b"fn main() {}\n".as_slice()));
        assert_eq!(snapshots_of(&ws, true, "rebuild/src/main.rs").unwrap().len(), 1);
        // The same contents as now: nothing older to bring back.
        assert!(contents(&ws, true, "scratch/FACTS.md", None, Some(b"- magic 0x10203040\n")).unwrap().is_none());
    }

    #[test]
    fn the_persons_own_repository_is_left_alone() {
        if !has_git() {
            return;
        }
        let d = tempfile::tempdir().unwrap();
        run(d.path(), &["init", "-q"]).unwrap();
        let ws = Workspace::create(d.path(), "Notes", "A notes app", TargetRef::None).unwrap();
        assert_eq!(snapshot(&ws, true, "x"), Err(Off::OtherRepository));
    }
}

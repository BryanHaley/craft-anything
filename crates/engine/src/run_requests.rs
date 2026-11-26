//! Pausing and resuming a project's build from outside the app: a request is a small file in the
//! config folder's `run-requests/`, written by `project_run_control` (the CLI, an agent, a script)
//! and taken by the desktop app, which pauses or continues that project as its own Pause and
//! Continue buttons do. A request made while the app is closed waits until it next starts.
//!
//! Each request is its own file, so writers never share one; the app is the only reader and
//! deletes each file it takes.

use craft_anything_evidence::ToolError;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

/// The request file's format version.
pub const VERSION: u32 = 1;
/// The folder, in the config folder, that requests are left in.
pub const DIR: &str = "run-requests";
/// The most requests taken at once (a folder filled by mistake can't stall the app).
const MAX_TAKEN: usize = 64;
/// The largest request file read.
const MAX_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RunAction {
    /// Stop the build at its next step, keeping everything (the app's Pause).
    Pause,
    /// Carry on a paused or stopped build where it left off (the app's Continue), or with a
    /// message, as if it were typed in the prompt box.
    Resume,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunRequest {
    pub version: u32,
    pub action: RunAction,
    /// The project's folder.
    pub project: PathBuf,
    /// For a resume: a message for the builder, sent as the person's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// When it was asked (ms since 1970), so requests are taken in order.
    pub at_ms: u64,
}

/// A pause is left in the project itself, and the run watches for it, so it needs nothing of the
/// app's screen: the app took a pause from the config folder only when its window drew, and a
/// window Windows wasn't drawing left the System 6 build running with the request taken.
pub const PAUSE_FILE: &str = "pause-request.json";

/// Where a project's pause request goes: its inbox folder.
pub fn pause_file(inbox_dir: &Path) -> PathBuf {
    inbox_dir.join(PAUSE_FILE)
}

/// Ask the run building the project whose inbox is `inbox_dir` to pause.
pub fn ask_pause(inbox_dir: &Path) -> Result<PathBuf, ToolError> {
    std::fs::create_dir_all(inbox_dir).map_err(|e| ToolError::io(inbox_dir.display(), e))?;
    let path = pause_file(inbox_dir);
    let json = serde_json::to_vec_pretty(&serde_json::json!({"version": VERSION, "at_ms": now_ms()})).map_err(|e| ToolError::internal(e.to_string()))?;
    crate::project::write_atomic(&path, &json)?;
    Ok(path)
}

/// Whether a pause was asked for since `since` (ms since 1970), taking the request when so; an
/// older one (left while nothing was building) is removed and doesn't count.
pub fn take_pause(inbox_dir: &Path, since_ms: u64) -> bool {
    let path = pause_file(inbox_dir);
    let Ok(bytes) = std::fs::read(&path) else { return false };
    let at = serde_json::from_slice::<serde_json::Value>(&bytes).ok().and_then(|v| v["at_ms"].as_u64()).unwrap_or(0);
    let _ = std::fs::remove_file(&path);
    at >= since_ms
}

/// Now, in ms since 1970, for [`take_pause`]'s `since_ms`.
pub fn now_millis() -> u64 {
    now_ms()
}

/// Where requests are left, for a config folder.
pub fn dir(config_dir: &Path) -> PathBuf {
    config_dir.join(DIR)
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)).unwrap_or(0)
}

static COUNT: AtomicU32 = AtomicU32::new(0);

/// Leave a request for the app. Returns the file it went in.
pub fn ask(config_dir: &Path, action: RunAction, project: &Path, message: Option<String>) -> Result<PathBuf, ToolError> {
    let folder = dir(config_dir);
    std::fs::create_dir_all(&folder).map_err(|e| ToolError::io(folder.display(), e))?;
    let request = RunRequest { version: VERSION, action, project: project.to_path_buf(), message, at_ms: now_ms() };
    let name = format!("{}-{}-{}.json", request.at_ms, std::process::id(), COUNT.fetch_add(1, Ordering::SeqCst));
    let path = folder.join(name);
    let json = serde_json::to_vec_pretty(&request).map_err(|e| ToolError::internal(e.to_string()))?;
    crate::project::write_atomic(&path, &json)?;
    Ok(path)
}

/// Every request waiting, oldest first, each removed as it's taken. A file that can't be read as a
/// request (another version, damaged, too big) is removed too, with a log line, so it can't come
/// back every time.
pub fn take(config_dir: &Path) -> Vec<RunRequest> {
    let folder = dir(config_dir);
    let mut files: Vec<PathBuf> =
        std::fs::read_dir(&folder).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "json")).collect();
    files.sort();
    let mut out = Vec::new();
    for path in files.into_iter().take(MAX_TAKEN) {
        let read = std::fs::metadata(&path)
            .ok()
            .filter(|m| m.len() <= MAX_BYTES)
            .and_then(|_| std::fs::read(&path).ok())
            .and_then(|b| serde_json::from_slice::<RunRequest>(&b).ok())
            .filter(|r| r.version == VERSION);
        // Taken or refused, it's gone: a request is acted on once.
        if std::fs::remove_file(&path).is_err() {
            continue;
        }
        match read {
            Some(r) => out.push(r),
            None => log::warn!("A run request that couldn't be read was removed: {}", path.display()),
        }
    }
    out.sort_by_key(|r| r.at_ms);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A pause asked since a run started is taken once; one from before it is dropped, not acted on.
    #[test]
    fn a_pause_counts_once_and_only_when_asked_since_the_run_started() {
        let d = tempfile::tempdir().unwrap();
        let inbox = d.path().join("inbox");
        assert!(!take_pause(&inbox, 0), "none asked");
        ask_pause(&inbox).unwrap();
        assert!(take_pause(&inbox, now_millis() - 60_000), "asked since");
        assert!(!take_pause(&inbox, 0), "taken once");
        ask_pause(&inbox).unwrap();
        assert!(!take_pause(&inbox, now_millis() + 60_000), "asked before the run");
        assert!(!pause_file(&inbox).exists(), "and dropped");
    }

    /// Requests come back once each, oldest first; anything that isn't a request is removed and
    /// skipped; an empty or missing folder gives nothing.
    #[test]
    fn requests_are_taken_once_in_order() {
        let d = tempfile::tempdir().unwrap();
        assert!(take(d.path()).is_empty(), "no folder yet");
        let a = ask(d.path(), RunAction::Pause, Path::new("D:/p/one"), None).unwrap();
        let b = ask(d.path(), RunAction::Resume, Path::new("D:/p/two"), Some("Carry on.".into())).unwrap();
        assert!(a.is_file() && b.is_file());
        std::fs::write(dir(d.path()).join("0-junk.json"), b"not a request").unwrap();
        let mut future = serde_json::to_value(RunRequest { version: 99, action: RunAction::Pause, project: "x".into(), message: None, at_ms: 1 }).unwrap();
        future["version"] = 99.into();
        std::fs::write(dir(d.path()).join("1-future.json"), future.to_string()).unwrap();
        std::fs::write(dir(d.path()).join("notes.txt"), b"left alone").unwrap();
        let got = take(d.path());
        assert_eq!(
            got.iter().map(|r| (r.action, r.project.clone())).collect::<Vec<_>>(),
            [(RunAction::Pause, "D:/p/one".into()), (RunAction::Resume, "D:/p/two".into())]
        );
        assert_eq!(got[1].message.as_deref(), Some("Carry on."));
        assert!(take(d.path()).is_empty(), "each is taken once, and bad files are gone");
        assert!(dir(d.path()).join("notes.txt").is_file(), "only request files are touched");
    }
}

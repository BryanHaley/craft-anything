//! Small model mode's background shuffler: while the model writes its next answer, its best one so
//! far is built again with its locals declared in other orders (`native_match_shuffle`), in a copy
//! of the split and an engine of its own, so its builds never meet the session's. Only an order
//! that matches every instruction is used: the session then builds that answer itself and ends.
//! Anything less is never shown to the model, as a permuter's half-steps are what such a model
//! chases instead of the source.

use super::*;
use craft_anything_engine::tools::reasm_tools::{shuffle::SHUFFLE_TOOL, small_model as sm};

/// An answer the shuffler found to match, waiting for the session to take it.
#[derive(Clone, Default)]
pub(super) struct Found(Arc<Mutex<Option<String>>>);

impl Found {
    pub fn ready(&self) -> bool {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).is_some()
    }

    pub fn take(&self) -> Option<String> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).take()
    }

    pub fn put(&self, code: String) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(code);
    }
}

/// One session's shuffler.
pub(super) struct Shuffler {
    engine: Arc<Engine>,
    split: PathBuf,
    /// The copy it works in, and the folder it made for it.
    folder: PathBuf,
    root: PathBuf,
    entry: u64,
    copied: bool,
    job: Option<(CancelToken, std::thread::JoinHandle<()>)>,
    pub found: Found,
}

/// Where the copies are, under the project's records.
const DIR: &str = "shuffle";

impl Shuffler {
    /// A shuffler for the function at `entry` of `split`, on an engine beside `engine`. The copy
    /// is made when there is an answer to try.
    pub fn new(engine: &Arc<Engine>, ws: &Workspace, split: &Path, entry: u64) -> Shuffler {
        let engine = engine.for_a_run(|| craft_anything_engine::Session::for_a_run_from(craft_anything_engine::Settings::default(), None, Some(true)));
        engine.session().ext.insert(Arc::new(InboxDir(ws.inbox_dir())));
        let root = ws.records_dir().join(small_model::SESSIONS_DIR).join(DIR);
        // One a closed app left behind.
        let _ = std::fs::remove_dir_all(&root);
        let folder = root.join(split.file_name().unwrap_or_default());
        Shuffler { engine, split: split.to_path_buf(), folder, root, entry, copied: false, job: None, found: Found::default() }
    }

    /// Try `answer`, which the split now holds, with its locals in other orders, in place of the
    /// one being tried. Nothing is tried for an answer with no order to change.
    pub fn try_orders(&mut self, ws: &Workspace, source: &Path, answer: &str, names: &[String]) {
        self.stop();
        // Only a file of the split's has a copy to change: the person's own isn't written to.
        if self.found.ready() || !sm::own_file(&self.split, source) || !sm::has_orders(answer, names) {
            return;
        }
        let toolchain = craft_anything_engine::accuracy::toolchain_for_folder(&ws.app_dir(), &self.split);
        if let Err(e) = sm::copy_split(&self.split, &self.folder, &toolchain, self.copied) {
            log::info!("small model mode's shuffler couldn't copy the split: {}", e.message);
            return;
        }
        self.copied = true;
        let cancel = CancelToken::default();
        let (engine, folder, entry, found, stop) = (self.engine.clone(), self.folder.clone(), self.entry, self.found.clone(), cancel.clone());
        let (answer, names) = (answer.to_string(), names.to_vec());
        let spawned = std::thread::Builder::new().name("small model shuffler".into()).spawn(move || {
            let opts = CallOptions::new(Caller::Ui).with_consent(craft_anything_engine::Consent::Granted).with_cancel(stop);
            let params = json!({"folder": folder.display().to_string(), "entry": format!("{entry:#x}")});
            match engine.call(SHUFFLE_TOOL, params, opts) {
                Ok(out) => {
                    if let Some(code) = whole_match(&out.to_json()["result"]).then(|| sm::reordered(&answer, &folder, entry, &names)).flatten() {
                        found.put(code);
                    }
                }
                Err(e) => log::info!("small model mode's shuffler stopped: {}", e.message),
            }
        });
        if let Ok(job) = spawned {
            self.job = Some((cancel, job));
        }
    }

    /// Stop the orders being tried, and wait for the build under way to end.
    pub fn stop(&mut self) {
        if let Some((cancel, job)) = self.job.take() {
            cancel.cancel();
            let _ = job.join();
        }
    }
}

/// Whether the shuffler's result is an order it kept that matches every instruction.
fn whole_match(r: &Value) -> bool {
    r["kept"] == true && r["out_of"].as_u64().is_some_and(|o| o > 0 && r["matched"].as_u64() == Some(o))
}

impl Drop for Shuffler {
    fn drop(&mut self) {
        self.stop();
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only an order kept that matches the whole function is taken; a better one that doesn't
    /// match, and a function that matched as it was, aren't.
    #[test]
    fn only_a_whole_match_is_taken() {
        let r = |kept: bool, matched: u64, out_of: u64| whole_match(&json!({"kept": kept, "matched": matched, "out_of": out_of}));
        assert!(r(true, 9, 9));
        assert!(!r(true, 8, 9) && !r(false, 9, 9) && !r(true, 0, 0) && !whole_match(&json!({"kept": false})));
    }
}

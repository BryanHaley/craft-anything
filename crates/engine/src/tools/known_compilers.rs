//! What a file's own code says of its compiler, for a file that carries no other tell: a folder of
//! compilers whose style was learned is compared with it, and the likeliest can be tried.

use craft_anything_decompile::report::{Compilers, Report, Trying, When, report};
use craft_anything_evidence::ToolError;
use std::path::Path;
use std::time::{Duration, Instant};

/// How deep the decompiler goes into a function's code.
const STACK: usize = 256 << 20;

/// The report on a file made at the time `when` says; with `seconds`, the likeliest compilers are started for that long at
/// most, or until `cancelled`.
pub(super) fn look(bytes: &[u8], folder: &str, when: &When, seconds: Option<u64>, cancelled: &(dyn Fn() -> bool + Sync)) -> Result<Report, ToolError> {
    let folder = super::artifact_tools::abs_path(folder, "known_compilers")?;
    let compilers = Compilers::read(&folder).map_err(ToolError::invalid)?;
    let work = std::env::temp_dir().join(format!("craft-anything-report-{}", std::process::id()));
    let end = Instant::now() + Duration::from_secs(seconds.unwrap_or(0));
    let run = || {
        let stop = || cancelled() || Instant::now() >= end;
        let trying = seconds.map(|_| Trying { work: Path::new(&work), stop: &stop });
        report(bytes, &compilers, when, trying.as_ref())
    };
    let made = std::thread::scope(|s| std::thread::Builder::new().stack_size(STACK).spawn_scoped(s, run).map(|t| t.join()));
    if seconds.is_some() {
        let _ = std::fs::remove_dir_all(&work);
    }
    match made {
        Ok(Ok(r)) => r.map_err(ToolError::invalid),
        Ok(Err(_)) => Err(ToolError::internal("the code couldn't be read")),
        Err(e) => Err(ToolError::internal(e.to_string())),
    }
}

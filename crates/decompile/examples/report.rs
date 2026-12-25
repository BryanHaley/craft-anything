//! Which compiler and flags made a file, and what in it no compiler made; nothing is written but
//! the report: `report <file> <styles folder> <settings.json> <work folder> <manifest.json>...`.
//! The settings are lists of choices, each a list of flags, for each family of compilers.

use craft_anything_decompile::maker::Maker;
use craft_anything_decompile::report::report;
use craft_anything_decompile::style::Known;
use craft_anything_decompile::which::Setting;
use std::collections::BTreeMap;
use std::path::Path;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [file, styles, settings, work, manifests @ ..] = &args[..] else {
        return eprintln!("report <file> <styles folder> <settings.json> <work folder> <manifest.json>...");
    };
    let _ = rayon::ThreadPoolBuilder::new().stack_size(64 << 20).build_global();
    let settings: BTreeMap<String, Vec<Setting>> = std::fs::read_to_string(settings).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
    let known: Vec<Known> = std::fs::read_dir(styles)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|f| f.path().extension().is_some_and(|e| e == "json"))
        .filter_map(|f| serde_json::from_str(&std::fs::read_to_string(f.path()).ok()?).ok())
        .collect();
    // The settings for a compiler are those of the longest name its own starts with.
    let own = |m: &Maker| settings.iter().filter(|s| m.id.starts_with(s.0.as_str())).max_by_key(|s| s.0.len()).map(|s| s.1.clone()).unwrap_or_default();
    let makers: Vec<(Maker, Vec<Setting>)> =
        manifests.iter().filter_map(|m| Maker::read(Path::new(m)).ok()).filter(|m| m.held.is_none()).map(|m| (own(&m), m)).map(|(s, m)| (m, s)).collect();
    let work = std::path::absolute(work).unwrap_or_else(|_| work.into());
    match std::fs::read(file).map_err(|e| e.to_string()).and_then(|b| report(&b, &known, &makers, &work)) {
        Ok(r) => println!("{}", serde_json::to_string_pretty(&r).unwrap_or_default()),
        Err(e) => eprintln!("{file}: {e}"),
    }
}

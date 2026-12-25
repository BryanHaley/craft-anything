//! Which compiler and flags made an object file, by trying them; nothing is written but a report:
//! `which <object> <settings.json> <work folder> <manifest.json>...`.
//! The settings are lists of choices, each a list of flags, for each family of compilers.

use craft_anything_decompile::any::{lifter, mode};
use craft_anything_decompile::laid;
use craft_anything_decompile::maker::Maker;
use craft_anything_decompile::which::{Setting, Trial};
use std::collections::BTreeMap;
use std::path::Path;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [object, settings, work, manifests @ ..] = &args[..] else { return eprintln!("which <object> <settings.json> <work folder> <manifest.json>...") };
    let _ = rayon::ThreadPoolBuilder::new().stack_size(64 << 20).build_global();
    let settings: BTreeMap<String, Vec<Setting>> =
        std::fs::read_to_string(settings).map_err(|e| e.to_string()).and_then(|t| serde_json::from_str(&t).map_err(|e| e.to_string())).unwrap_or_else(|e| {
            eprintln!("{e}");
            BTreeMap::new()
        });
    let read = std::fs::read(object).map_err(|e| e.to_string()).and_then(|b| laid::read(&b));
    let laid = match read.map(|mut l| if l.is_empty() { None } else { Some(l.remove(0).stripped()) }) {
        Ok(Some(l)) => l,
        Ok(None) => return eprintln!("nothing in it"),
        Err(e) => return eprintln!("{e}"),
    };
    let Some(l) = lifter(mode(&laid)) else { return eprintln!("no definition of {}", laid.processor) };
    // The settings for a compiler are those of the longest name its own starts with.
    let own = |m: &Maker| settings.iter().filter(|s| m.id.starts_with(s.0.as_str())).max_by_key(|s| s.0.len()).map(|s| s.1.clone()).unwrap_or_default();
    let makers: Vec<(Maker, Vec<Setting>)> = manifests
        .iter()
        .filter_map(|m| Maker::read(Path::new(m)).map_err(|e| eprintln!("{e}")).ok())
        .filter(|m| m.held.is_none())
        .map(|m| {
            let s = own(&m);
            (m, s)
        })
        .collect();
    let work = std::path::absolute(work).unwrap_or_else(|_| work.into());
    let language = |m: &Maker, f: &[String]| m.language(laid.processor, f);
    let found = Trial { laid: &laid, lifter: &l, work: &work, language: &language, stop: &|| false }.find(&makers);
    println!("{}", serde_json::to_string_pretty(&found).unwrap_or_default());
}

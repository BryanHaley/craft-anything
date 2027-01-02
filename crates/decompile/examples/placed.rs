//! A finished program with its drafts compiled and put in it, those in a list only:
//! `placed <program> <manifest.json> "<flags>" <drafts folder> <out file> [list of entries] [bare | each]`.

use craft_anything_decompile::bench::Bench;
use craft_anything_decompile::maker::{Maker, Unit};
use craft_anything_decompile::{brought, linked, placed};
use std::collections::BTreeSet;
use std::path::Path;

fn run(args: &[String]) -> Result<(), String> {
    let [program, manifest, flags, drafts, out, rest @ ..] = args else { return Err("too few arguments".into()) };
    let bytes = std::fs::read(program).map_err(|e| e.to_string())?;
    let maker = Maker::read(Path::new(manifest))?;
    let laid = linked::read(&bytes, true)?.laid;
    let library = brought::find(&laid, &brought::archives(Path::new(&maker.root)));
    let b = Bench::open(&bytes, maker, flags.split_whitespace().map(String::from).collect(), library, Path::new(drafts).join("work"))?;
    let only: Option<BTreeSet<u32>> = rest
        .first()
        .and_then(|l| std::fs::read_to_string(l).ok())
        .map(|t| t.split_whitespace().filter_map(|w| u32::from_str_radix(w.trim_start_matches("0x"), 16).ok()).collect());
    let text = |e: &u32| {
        let at = |x: &str| std::fs::read_to_string(Path::new(drafts).join(format!("{e:08x}.{x}"))).ok().map(|text| Unit { text, cpp: x == "cpp" });
        at("cpp").or_else(|| at("c"))
    };
    let all: Vec<(u32, Unit)> =
        b.any.program.functions.keys().filter(|e| only.as_ref().is_none_or(|o| o.contains(e))).filter_map(|e| Some((*e, text(e)?))).collect();
    let units: Vec<Unit> = all.iter().map(|a| a.1.clone()).collect();
    let made: Vec<_> = all.iter().zip(b.compile(&units)).filter_map(|((e, _), m)| Some((*e, b.placed(*e, m.ok()?, &|_| None)))).collect();
    let refs: Vec<_> = made.iter().map(|(e, m)| (*e, m)).collect();
    // A program for each, with only that one in it.
    if rest.get(1).is_some_and(|m| m == "each") {
        std::fs::create_dir_all(out).map_err(|e| e.to_string())?;
        for r in refs.iter().filter(|r| !b.near(r.0, r.1).is_some_and(|n| n.exact)) {
            let p = placed::put(&b, &[*r], false)?;
            for (e, why) in &p.left {
                println!("{e:x} left: {why}");
            }
            if p.left.is_empty() {
                std::fs::write(Path::new(out).join(format!("{:x}.bin", r.0)), &p.program).map_err(|e| e.to_string())?;
            }
        }
        return Ok(());
    }
    let p = placed::put(&b, &refs, rest.len() > 1)?;
    std::fs::write(out, &p.program).map_err(|e| e.to_string())?;
    println!("{} of {} in it, {} behind; left: {:?}", p.functions, all.len(), p.moved.len(), p.left.iter().take(12).collect::<Vec<_>>());
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let _ = rayon::ThreadPoolBuilder::new().num_threads(8).stack_size(64 << 20).build_global();
    if let Err(e) = rayon::join(|| run(&args), || ()).0 {
        eprintln!("{e}");
        std::process::exit(1);
    }
}

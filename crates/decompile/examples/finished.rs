//! A finished program and its compiler's description to a draft of every function:
//! `finished <program> <manifest.json> "<flags>" <out folder>`.

use craft_anything_decompile::bench::Bench;
use craft_anything_decompile::maker::Maker;
use craft_anything_decompile::{brought, drafts, linked};
use std::path::{Path, PathBuf};
use std::time::Instant;

fn run(program: &str, manifest: &str, flags: &str, out: &str) -> Result<(), String> {
    let t = Instant::now();
    let bytes = std::fs::read(program).map_err(|e| e.to_string())?;
    let maker = Maker::read(Path::new(manifest))?;
    let laid = linked::read(&bytes, true)?.laid;
    let library = brought::find(&laid, &brought::archives(Path::new(&maker.root)));
    println!("{:?}: {} pieces of the library, {} functions", t.elapsed(), library.len(), library.iter().map(|b| b.functions.len()).sum::<usize>());
    let out = std::path::absolute(out).unwrap_or_else(|_| PathBuf::from(out));
    let b = Bench::open(&bytes, maker, flags.split_whitespace().map(String::from).collect(), library, out.join("work"))?;
    println!("{:?}: opened, {} functions", t.elapsed(), b.any.program.functions.len());
    let r = drafts::write(&b, &out)?;
    println!("{:?}: {:?}", t.elapsed(), r.totals);
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [program, manifest, flags, out] = &args[..] else {
        eprintln!("finished <program> <manifest.json> \"<flags>\" <out folder>");
        std::process::exit(2);
    };
    let _ = rayon::ThreadPoolBuilder::new().num_threads(10).stack_size(64 << 20).build_global();
    if let Err(e) = rayon::join(|| run(program, manifest, flags, out), || ()).0 {
        eprintln!("{e}");
        std::process::exit(1);
    }
}

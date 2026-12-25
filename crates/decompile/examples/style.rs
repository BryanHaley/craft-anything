//! Learn how compilers write, and tell which one wrote a file:
//! `style learn <manifest.json> <flags> <out folder> <sample>...` adds one compiler's file to the folder;
//! `style tell <folder> <object>...` names the likeliest for each.

use craft_anything_decompile::any::{lifter, mode};
use craft_anything_decompile::laid;
use craft_anything_decompile::maker::{Maker, Unit};
use craft_anything_decompile::style::{Known, Style, tell};
use std::path::Path;

fn learn(manifest: &str, flags: &str, out: &str, samples: &[String]) -> Result<String, String> {
    let maker = Maker::read(Path::new(manifest))?;
    let out = std::path::absolute(out).map_err(|e| e.to_string())?;
    let read = |s: &String| Some(Unit { text: std::fs::read_to_string(s).ok()?, cpp: !s.ends_with(".c") });
    let units: Vec<Unit> = samples.iter().filter_map(read).collect();
    let all: Vec<String> = flags.split_whitespace().map(str::to_string).collect();
    let mut sum: Option<(Style, &'static str)> = None;
    let (mut good, mut why) = (0, String::new());
    for o in maker.compile(&units, &all, &out.join("work")) {
        match o.and_then(|b| laid::read(&b)) {
            Ok(list) => {
                for l in list {
                    let Some(x) = lifter(mode(&l)) else { continue };
                    let s = Style::of(&l.clone().stripped(), &x);
                    match &mut sum {
                        Some((t, _)) => t.add(&s),
                        None => sum = Some((s, mode(&l))),
                    }
                }
                good += 1;
            }
            Err(e) => why = e.lines().next().unwrap_or("").chars().take(120).collect(),
        }
    }
    let (s, p) = sum.ok_or_else(|| format!("nothing compiled: {why}"))?;
    let name: String = format!("{}{}", maker.id, all.concat()).chars().map(|c| if c.is_alphanumeric() || "-._".contains(c) { c } else { '_' }).collect();
    let text = serde_json::to_string(&Known::new(&maker.id, flags, p, &s)).map_err(|e| e.to_string())?;
    std::fs::write(out.join(format!("{name}.json")), text).map_err(|e| e.to_string())?;
    Ok(format!("{} {flags}: {good} of {} files, {} instructions", maker.id, units.len(), s.instructions))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["learn", manifest, flags, out, ..] => println!("{}", learn(manifest, flags, out, &args[4..]).unwrap_or_else(|e| format!("{manifest} {flags}: {e}"))),
        ["tell", folder, ..] => {
            let files = std::fs::read_dir(folder).into_iter().flatten().flatten().filter_map(|f| std::fs::read_to_string(f.path()).ok());
            let known: Vec<Known> = files.filter_map(|t| serde_json::from_str(&t).ok()).collect();
            for o in &args[2..] {
                let Some(l) = std::fs::read(o).ok().and_then(|b| laid::read(&b).ok()).and_then(|l| l.into_iter().next()) else {
                    println!("{o}\tunread");
                    continue;
                };
                let Some(x) = lifter(mode(&l)) else { continue };
                let found = tell(&known, &l.stripped(), &x);
                let list: Vec<String> = found.iter().take(6).map(|(k, d)| format!("{} {} {:.3}", k.compiler, k.flags, d)).collect();
                println!("{o}\t{}", list.join("\t"));
            }
        }
        _ => eprintln!("style learn <manifest.json> <flags> <out folder> <sample>... | style tell <folder> <object>..."),
    }
}

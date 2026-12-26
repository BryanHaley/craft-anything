//! How well functions are found in linked files with no names left.
//! `find make <manifest.json> "<flags>" <shared|program> <out file> <sample>...` links samples into one file;
//! `find <file>...` finds each file's functions without its names, and counts them against those
//! (a Visual C++ file's are in the linker's map beside it).

use craft_anything_decompile::any::{lifter, mode};
use craft_anything_decompile::linked;
use craft_anything_decompile::maker::{Maker, Unit};
use std::collections::BTreeMap;
use std::path::Path;

fn make(manifest: &str, flags: &str, shared: bool, out: &str, samples: &[String]) -> Result<String, String> {
    let maker = Maker::read(Path::new(manifest))?;
    let flags: Vec<String> = flags.split_whitespace().map(str::to_string).collect();
    let text = |s: &String| std::fs::read_to_string(s).map(|text| Unit { text, cpp: !s.ends_with(".c") }).map_err(|e| format!("{s}: {e}"));
    let units = samples.iter().map(text).collect::<Result<Vec<_>, _>>()?;
    let work = std::path::absolute(out).map_err(|e| e.to_string())?.with_extension("work");
    let made = maker.compile(&units, &flags, &work);
    let bad: Vec<&String> = made.iter().filter_map(|m| m.as_ref().err()).collect();
    let said = bad.first().map(|e| e.lines().find(|l| l.contains("rror")).unwrap_or("").to_string()).unwrap_or_default();
    let missed = bad.len();
    let objects: Vec<Vec<u8>> = made.into_iter().flatten().collect();
    let visual = maker.id.starts_with("msvc");
    let map = std::path::absolute(out).map_err(|e| e.to_string())?.with_extension("map");
    let plain = std::env::var_os("LINK_PLAIN").is_some();
    let mut more = if plain { Vec::new() } else if visual { vec![format!("/MAP:{}", map.display()), "/FORCE:MULTIPLE".into()] } else { vec!["-Wl,--allow-multiple-definition".to_string()] };
    more.extend(std::env::var("LINK_WITH").unwrap_or_default().split_whitespace().map(str::to_string));
    let file = maker.link(&objects, shared, &flags, &more, &work)?;
    std::fs::write(out, &file).map_err(|e| e.to_string())?;
    let _ = std::fs::remove_dir_all(&work);
    Ok(format!("{out}: {} bytes, {missed} of {} samples left out {said}", file.len(), samples.len()))
}

/// The functions a Visual C++ linker's map names, with their addresses.
fn mapped(path: &Path) -> Option<BTreeMap<u32, String>> {
    let text = String::from_utf8_lossy(&std::fs::read(path).ok()?).into_owned();
    let line = |l: &str| {
        let w: Vec<&str> = l.split_whitespace().collect();
        let own = w.first()?.contains(':') && w.get(3) == Some(&"f");
        own.then(|| Some((u64::from_str_radix(w[2], 16).ok()? as u32, w[1].to_string())))?
    };
    Some(text.lines().filter_map(line).collect())
}

fn count(path: &str) -> Result<String, String> {
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    let named = linked::read(&bytes, true)?;
    let bare = linked::read(&bytes, false)?;
    let l = lifter(mode(&bare.laid)).ok_or("no processor definition")?;
    let map = mapped(&Path::new(path).with_extension("map"));
    let code = |a: &u32| named.laid.image.is_code(*a) && !named.laid.missing.contains_key(a);
    let mut own: BTreeMap<u32, (u32, String)> = match map {
        Some(m) => {
            // A 64-bit file is put where 32 bits reach.
            let low = m.keys().next().copied().unwrap_or(0) & 0xffff_0000;
            let at = |a: u32| if named.laid.image.is_code(a) { a } else { a.wrapping_sub(low).wrapping_add(0x40_0000) };
            m.into_iter().map(|(a, n)| (at(a), (0, n))).collect()
        }
        None => named.laid.functions.iter().map(|f| (f.at, (f.size, f.name.clone()))).collect(),
    };
    own.retain(|a, _| code(a));
    let start = std::time::Instant::now();
    let bare = if std::env::var_os("NO_TABLES").is_some() { bare.without_tables() } else { bare };
    let found = bare.functions(&l);
    let took = start.elapsed().as_secs_f32();
    let got: BTreeMap<u32, u32> = found.functions.iter().map(|f| (f.at, f.size)).collect();
    let right = own.keys().filter(|a| got.contains_key(a)).count();
    let missed: Vec<_> = own.iter().filter(|o| !got.contains_key(o.0)).collect();
    let extra: Vec<_> = got.iter().filter(|g| !own.contains_key(g.0)).collect();
    let ends: Vec<_> = own.iter().filter(|(a, o)| o.0 > 0 && got.get(a).is_some_and(|n| *n != o.0)).collect();
    let mut out = format!(
        "{:44} {:7} {:5} functions, {right:5} found, {:4} missed, {:4} invented, {:4} end elsewhere, {took:.1} s",
        Path::new(path).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
        named.laid.processor,
        own.len(),
        missed.len(),
        extra.len(),
        ends.len()
    );
    let most = std::env::var("LIST").ok().and_then(|n| n.parse().ok()).unwrap_or(0);
    let before = |a: u32| own.range(..a).next_back().map_or(String::new(), |o| format!("{}+{:x} of {:x}", o.1.1, a - o.0, o.1.0));
    out.extend(missed.iter().take(most).map(|(a, o)| format!("\n    missed {a:08x} {} ({:x})", o.1, o.0)));
    out.extend(extra.iter().take(most).map(|(a, n)| format!("\n    invented {a:08x} {n:x} long, in {}", before(**a))));
    out.extend(ends.iter().take(most).map(|(a, o)| format!("\n    ends {a:08x} {}: {:x} long, not {:x}", o.1, o.0, got[a])));
    Ok(out)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let said: Vec<Result<String, String>> = match args.first().map(String::as_str) {
        Some("make") if args.len() > 5 => vec![make(&args[1], &args[2], args[3] == "shared", &args[4], &args[5..])],
        _ => args.iter().map(|a| count(a).map_err(|e| format!("{a}: {e}"))).collect(),
    };
    for s in said {
        println!("{}", s.unwrap_or_else(|e| e.lines().take(6).collect::<Vec<_>>().join("\n")));
    }
}

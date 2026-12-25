//! Compile samples, take their names away, decompile them, compile the result with the same compiler
//! and flags, and compare: `samples <manifest.json> <out folder> "<flags>" <sample>...`.
//! `-I` for the samples' own headers may be among the flags; the result is compiled without it.

#[path = "running/mod.rs"]
mod running;

use craft_anything_decompile::any::{Any, Near, lifter, mode};
use craft_anything_decompile::laid::{self, Laid};
use craft_anything_decompile::language::{Habits, Language, PLAIN, Places};
use craft_anything_decompile::maker::{Maker, Unit};
use craft_anything_decompile::rest;
use rayon::prelude::*;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

struct Done {
    name: String,
    near: Option<Near>,
    /// Whether it does what the original does, when that was looked at.
    does: Option<running::Verdict>,
    /// Why there's nothing to compare.
    why: String,
}

fn first_line(s: &str) -> String {
    // GCC before 3 only says where, and then what.
    let idle = |l: &&str| l.trim().is_empty() || l.contains("In function") || l.contains("warning") || l.contains("::");
    let l = s.lines().find(|l| l.contains("error") || l.contains("Error")).or_else(|| s.lines().find(|l| !idle(l)));
    l.unwrap_or("").chars().take(200).collect()
}

fn one(maker: &Maker, original: &Laid, bytes: &Vec<u8>, flags: &[String], out: &Path) -> Vec<Done> {
    let names: Vec<(u32, String)> = original.functions.iter().map(|f| (f.at, f.name.clone())).collect();
    let name = |e: u32| names.iter().find(|n| n.0 == e).map_or_else(String::new, |n| n.1.clone());
    let failed = |why: &str| names.iter().map(|n| Done { name: n.1.clone(), near: None, does: None, why: why.to_string() }).collect::<Vec<_>>();
    let Some(l) = lifter(mode(original)) else { return failed("no processor definition") };
    // Every GCC and Clang since 3 has a name for it.
    let size = match (maker.family.as_str(), original.processor) {
        ("msvc", "x64" | "arm64") => "unsigned __int64",
        (_, "x64" | "arm64") => "__SIZE_TYPE__",
        _ => "unsigned int",
    };
    let never = if maker.family == "msvc" || maker.id.starts_with("msvc") {
        // Known since Visual C++ 6.
        if maker.id.starts_with("msvc4") || maker.id.starts_with("msvc5") { ("", "") } else { ("__declspec(noreturn) ", "") }
    } else if maker.id.contains("gcc") || maker.id.contains("clang") || maker.id.contains("agbcc") {
        ("", " __attribute__((noreturn))")
    } else {
        ("", "")
    };
    let language = if maker.int64 {
        Language { long: "__int64", unsigned_long: "unsigned __int64", suffix: "i64", size, never, ..PLAIN }
    } else {
        Language { size, never, ..PLAIN }
    };
    let plain = !flags.iter().any(|f| f.starts_with("-O") && f != "-O0");
    let any_mips = original.processor.starts_with("mips");
    // Compiled small samples say so for each (GCC's later instruction scheduler).
    let scheduled = flags.iter().any(|f| f == "-O2" || f == "-O3");
    let last_store = match maker.id.as_str() {
        i if !scheduled || !(i.starts_with("ee-gcc") || i.starts_with("psp-gcc")) => 0,
        i if i.starts_with("ee-gcc3") => 2,
        _ => 1,
    };
    let ido = maker.family == "ido" || maker.id.starts_with("ido");
    let gcc = maker.id.contains("gcc") || maker.id.contains("egcs") || maker.id.starts_with("psyq") || maker.id.contains("clang");
    let language = Language { habits: Habits { last_store, rereads: ido, spares: ido, numbers: ido, tails: gcc && !flags.iter().any(|f| f == "-O0"), turns: ido, counts: ido, plain, places: if ido { Places::Down } else if gcc && any_mips { Places::Up } else { Places::Unknown }, reverses: gcc && !maker.id.contains("clang") && !flags.iter().any(|f| f == "-O0" || f == "-O1") }, ..language };
    // To see what each is worth: `HABITS=-tails,+rereads`.
    let mut language = language;
    for h in std::env::var("HABITS").unwrap_or_default().split(',') {
        let on = h.starts_with('+');
        let place = match h.trim_start_matches(['+', '-']) {
            "tails" => &mut language.habits.tails,
            "turns" => &mut language.habits.turns,
            "counts" => &mut language.habits.counts,
            "reverses" => &mut language.habits.reverses,
            "rereads" => &mut language.habits.rereads,
            "numbers" => &mut language.habits.numbers,
            "spares" => &mut language.habits.spares,
            "plain" => &mut language.habits.plain,
            _ => continue,
        };
        *place = on;
    }
    let Some(any) = Any::new(original.clone().stripped(), maker.abi.as_deref(), language, &l) else { return failed("no calling convention") };
    let written = any.decompile(&l);
    let units: Vec<Unit> = written.iter().filter_map(|w| Some(Unit { text: w.text.clone().ok()?, cpp: false })).collect();
    let sources: Vec<(u32, String)> = written.iter().filter_map(|w| Some((w.entry, w.text.clone().ok()?))).collect();
    let mut made = maker.compile(&units, flags, &out.join("work")).into_iter();
    let mut done = Vec::new();
    for w in written {
        let mut d = Done { name: name(w.entry), near: None, does: None, why: String::new() };
        let safe: String = d.name.chars().map(|c| if c.is_alphanumeric() || c == '_' { c } else { '-' }).take(80).collect();
        let file = out.join(format!("{safe}.c"));
        match w.text {
            Err(e) => d.why = format!("not written: {e}"),
            Ok(text) => {
                let mut text = text;
                match made.next().unwrap_or(Err("not compiled".into())) {
                    Err(e) => d.why = format!("doesn't compile: {}", first_line(&e)),
                    Ok(b) => match laid::read(&b).ok().and_then(|l| l.into_iter().next()) {
                        None => d.why = "its object can't be read".into(),
                        Some(m) => {
                            let at = m.functions.iter().find(|f| craft_anything_decompile::score::address_in(&f.name) == Some(w.entry)).map(|f| f.at);
                            d.near = at.and_then(|a| any.compare(w.entry, &m, a, &l));
                            if std::env::var_os("SAMPLES_RUN").is_some() {
                                d.does = at.map(|a| running::compare(&any, w.entry, &m, a));
                            }
                            if d.near.is_none() {
                                d.why = "it isn't in its object".into();
                            }
                        }
                    },
                }
                text.push_str(&format!("\n// {} {:?} {}\n", d.name, d.near, d.why));
                let _ = std::fs::write(file, text);
            }
        }
        done.push(d);
    }
    if std::env::var_os("SAMPLES_LINK").is_some() {
        link(maker, original, bytes, flags, out, &sources, &mut done);
    }
    done
}

/// Put the whole file together again: what compiles as source, the rest as it was, linked as a
/// shared library, where nothing has to be there but what the original asked for too.
fn link(maker: &Maker, original: &Laid, bytes: &Vec<u8>, flags: &[String], out: &Path, sources: &[(u32, String)], done: &mut Vec<Done>) {
    let named: Vec<Unit> = sources.iter().map(|s| Unit { text: rest::defines(original, &s.1) + &s.1, cpp: false }).collect();
    let made = maker.compile(&named, flags, &out.join("work"));
    let (mut objects, mut kept): (Vec<Vec<u8>>, BTreeSet<u32>) = (Vec::new(), original.functions.iter().map(|f| f.at).collect());
    let mut wanted = BTreeSet::new();
    for ((entry, _), o) in sources.iter().zip(made) {
        let Ok(o) = o else { continue };
        let Some(l) = laid::read(&o).ok().and_then(|l| l.into_iter().next()) else { continue };
        wanted.extend(l.missing.into_values());
        kept.remove(entry);
        objects.push(o);
    }
    let kept_count = kept.len();
    let said = rest::object(original, &kept, &wanted).and_then(|o| {
        objects.push(o);
        maker.link(&objects, true, flags, &out.join("work"))
    });
    // One that isn't whole without others can't be linked alone, the original either.
    let said = said.map_err(|e| {
        if maker.link(std::slice::from_ref(bytes), true, flags, &out.join("work")).is_ok() { e } else { "the original doesn't link alone either".into() }
    });
    let why = match said {
        Ok(b) => format!("links: {} bytes, {kept_count} functions as they were", b.len()),
        Err(e) => format!("doesn't link: {}", first_line(&e)),
    };
    done.push(Done { name: "(whole)".into(), near: None, does: None, why });
}

fn main() {
    // One sample's work may start another's on the same stack.
    let _ = rayon::ThreadPoolBuilder::new().stack_size(64 << 20).build_global();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [manifest, out, flags, samples @ ..] = &args[..] else {
        eprintln!("samples <manifest.json> <out folder> \"<flags>\" <sample>...");
        std::process::exit(2);
    };
    let maker = match Maker::read(Path::new(manifest)) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    let all: Vec<String> = flags.split_whitespace().map(str::to_string).collect();
    let own: Vec<String> = all.iter().filter(|f| !f.starts_with("-I") && !f.starts_with("/I")).cloned().collect();
    let out = std::path::absolute(out).unwrap_or_else(|_| PathBuf::from(out));
    let units: Vec<Unit> =
        samples.iter().filter_map(|s| Some(Unit { text: std::fs::read_to_string(s).ok()?, cpp: Path::new(s).extension().is_some_and(|e| e != "c") })).collect();
    let objects = maker.compile(&units, &all, &out.join("work"));
    let results: Vec<(String, Vec<Done>)> = samples
        .par_iter()
        .zip(objects)
        .map(|(s, o)| {
            let stem = Path::new(s).file_stem().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default();
            let folder = out.join(&stem);
            let _ = std::fs::create_dir_all(&folder);
            let done = match o {
                Err(e) => vec![Done { name: format!("({stem})"), near: None, does: None, why: format!("sample doesn't compile: {}", first_line(&e)) }],
                Ok(b) => match laid::read(&b) {
                    Err(e) => vec![Done { name: format!("({stem})"), near: None, does: None, why: format!("sample's object can't be read: {e}") }],
                    Ok(list) => list.iter().flat_map(|l| one(&maker, l, &b, &own, &folder)).collect(),
                },
            };
            (stem, done)
        })
        .collect();
    let mut total = (0, 0, 0, 0.0, 0);
    let mut lines = String::new();
    let mut whys: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for (stem, done) in &results {
        let (mut exact, mut built, mut share) = (0, 0, 0.0);
        let functions = done.iter().filter(|d| d.name != "(whole)");
        if let Some(w) = done.iter().find(|d| d.name == "(whole)") {
            *whys.entry(w.why.split(':').take(if w.why.starts_with("links") { 1 } else { 9 }).collect()).or_default() += 1;
        }
        for d in functions.clone() {
            let n = d.near.clone().unwrap_or_default();
            exact += usize::from(n.exact);
            built += usize::from(d.near.is_some());
            share += n.share;
            total.4 += if n.exact { n.instructions } else { 0 };
            if !d.why.is_empty() {
                *whys.entry(d.why.chars().map(|c| if c.is_ascii_digit() { '#' } else { c }).collect()).or_default() += 1;
            }
            let does = d.does.map_or(String::new(), |v| format!("{v:?}"));
            lines.push_str(&format!("{stem}\t{}\t{}\t{:.3}\t{}\t{}\t{does}\n", d.name, if n.exact { "exact" } else { "-" }, n.share, n.instructions, d.why));
            if let Some(v) = d.does {
                *whys.entry(format!("runs: {v:?}{}", if n.exact { " (exact)" } else { "" })).or_default() += 1;
            }
        }
        println!(
            "{stem}: {} functions, {built} built, {exact} exact, {:.1}% alike",
            functions.clone().count(),
            100.0 * share / functions.clone().count().max(1) as f64
        );
        total = (total.0 + functions.count(), total.1 + built, total.2 + exact, total.3 + share, total.4);
    }
    let _ = std::fs::write(out.join("results.tsv"), lines);
    println!(
        "{} {flags}: {} functions, {} built, {} exact ({:.1}%, {} instructions), {:.1}% alike",
        maker.id,
        total.0,
        total.1,
        total.2,
        100.0 * total.2 as f64 / total.0.max(1) as f64,
        total.4,
        100.0 * total.3 / total.0.max(1) as f64
    );
    let mut whys: Vec<_> = whys.into_iter().collect();
    whys.sort_by_key(|w| std::cmp::Reverse(w.1));
    for (w, n) in whys.iter().take(12) {
        println!("  {n} x {w}");
    }
}

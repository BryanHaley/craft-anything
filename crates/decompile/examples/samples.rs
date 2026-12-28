//! Compile samples, take their names away, decompile them, compile the result with the same compiler
//! and flags, and compare: `samples <manifest.json> <out folder> "<flags>" <sample>...`.
//! `-I` for the samples' own headers may be among the flags; the result is compiled without it.

#[path = "running/mod.rs"]
mod running;

use craft_anything_decompile::any::{Any, Near, Written, lifter, mode};
use craft_anything_decompile::laid::{self, Laid};
use craft_anything_decompile::linked;
use craft_anything_decompile::maker::{Maker, Unit};
use craft_anything_decompile::pcode::Lifter;
use craft_anything_decompile::rest;
use craft_anything_platform::sync::{Mutex, MutexGuard};
use rayon::prelude::*;
use std::collections::BTreeSet;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::PoisonError;
use std::time::{Duration, Instant};

struct Done {
    entry: u32,
    name: String,
    near: Option<Near>,
    /// Whether it does what the original does, when that was looked at.
    does: Option<running::Verdict>,
    /// Why there's nothing to compare.
    why: String,
    /// It's what the second try gave.
    again: bool,
}

fn first_line(s: &str) -> String {
    // GCC before 3 only says where, and then what.
    let idle = |l: &&str| l.trim().is_empty() || l.contains("In function") || l.contains("warning") || l.contains("::");
    let l = s.lines().find(|l| l.contains("error") || l.contains("Error")).or_else(|| s.lines().find(|l| !idle(l)));
    l.unwrap_or("").chars().take(200).collect()
}

fn one(maker: &Maker, original: &Laid, (bytes, cpp): (&Vec<u8>, bool), flags: &[String], out: &Path) -> Vec<Done> {
    let names: Vec<(u32, String)> = original.functions.iter().map(|f| (f.at, f.name.clone())).collect();
    let name = |e: u32| names.iter().find(|n| n.0 == e).map_or_else(String::new, |n| n.1.clone());
    let failed = |why: &str| {
        names.iter().map(|n| Done { entry: n.0, name: n.1.clone(), near: None, does: None, why: why.to_string(), again: false }).collect::<Vec<_>>()
    };
    let Some(l) = lifter(mode(original)) else { return failed("no processor definition") };
    let language = maker.language(original.processor, flags);
    // Only this front end reads what C++ adds.
    let plus = cpp && maker.convention() == Some("x86-visual") || std::env::var("SAMPLES_CPP").is_ok_and(|v| v != "0");
    // To see what each is worth: `HABITS=-tails,+rereads`.
    let mut language = language;
    language.plus = plus;
    // `SAMPLES_CPP=0` for C whatever the program was.
    language.both &= std::env::var("SAMPLES_CPP").as_deref() != Ok("0");
    for h in std::env::var("HABITS").unwrap_or_default().split(',') {
        let on = h.starts_with('+');
        let place = match h.trim_start_matches(['+', '-']) {
            "tails" => &mut language.habits.tails,
            "turns" => &mut language.habits.turns,
            "counts" => &mut language.habits.counts,
            "reverses" => &mut language.habits.reverses,
            "rereads" => &mut language.habits.rereads,
            "numbers" => &mut language.habits.numbers,
            "leaves" => &mut language.habits.leaves,
            "last" => &mut language.habits.last,
            "spares" => &mut language.habits.spares,
            "scales" => &mut language.habits.scales,
            "plain" => &mut language.habits.plain,
            _ => continue,
        };
        *place = on;
    }
    let Some(any) = Any::new(original.clone().stripped(), maker.convention(), language, &l) else { return failed("no calling convention") };
    let file = out.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    // Only the decompiling is timed: a compiler may have to wait for its turn.
    let timed = |write: &dyn Fn() -> Vec<Written>| {
        busy().push((file.clone(), Instant::now()));
        let written = write();
        busy().retain(|b| b.0 != file);
        written
    };
    // `SAMPLES_ONLY=name,name` for a look at a few of a big program's.
    let only = std::env::var("SAMPLES_ONLY").ok();
    let first = timed(&|| match &only {
        Some(o) => any.decompile_some(&l, &|e| o.split(',').any(|n| n == name(e))),
        None => any.decompile(&l),
    });
    let run = Tries { maker, any: &any, lifter: &l, flags };
    let (mut done, mut sources) = run.compare(first, &name, out);
    // One more try for those that didn't come out the same.
    let missed = |d: &Done| !d.near.as_ref().is_some_and(|n| n.exact);
    if std::env::var("SAMPLES_TRIES").as_deref() != Ok("1") {
        let second = out.join("other");
        let again: Vec<Written> = timed(&|| any.other_way(&l)).into_iter().filter(|w| done.iter().any(|d| d.entry == w.entry && missed(d))).collect();
        let (others, texts) = run.compare(again, &name, &second);
        for mut o in others {
            let Some(d) = done.iter_mut().find(|d| d.entry == o.entry) else { continue };
            if missed(&o) && (d.near.is_some() || o.near.is_none()) {
                continue;
            }
            if let Some(t) = texts.iter().find(|t| t.0 == o.entry) {
                sources.retain(|s| s.0 != o.entry);
                sources.push(t.clone());
            }
            let _ = std::fs::rename(second.join(source_name(&o.name)), out.join(source_name(&o.name)));
            o.again = true;
            *d = o;
        }
    }
    // C++ names say more than a function's own, so no line can give them.
    if std::env::var_os("SAMPLES_LINK").is_some() && !plus {
        link(maker, original, bytes, flags, out, &sources, &mut done);
    }
    done
}

fn source_name(function: &str) -> String {
    let safe: String = function.chars().map(|c| if c.is_alphanumeric() || c == '_' { c } else { '-' }).take(80).collect();
    format!("{safe}.c")
}

/// Compile, but for what was compiled before: with `SAMPLES_CACHE`, a folder, each object is kept there
/// under what its compiler, flags and text come to, so a second run only compiles what's written anew.
fn compiled(maker: &Maker, units: &[Unit], flags: &[String], work: &Path) -> Vec<Result<Vec<u8>, String>> {
    let Some(folder) = std::env::var_os("SAMPLES_CACHE").map(PathBuf::from) else { return maker.compile(units, flags, work) };
    let _ = std::fs::create_dir_all(&folder);
    let place = |u: &Unit| {
        let sum = |salt: u8| {
            let mut h = DefaultHasher::new();
            (salt, &maker.id, flags, u.cpp, &u.text).hash(&mut h);
            h.finish()
        };
        folder.join(format!("{:016x}{:016x}.o", sum(1), sum(2)))
    };
    let mut out: Vec<Option<Result<Vec<u8>, String>>> = units.iter().map(|u| std::fs::read(place(u)).ok().map(Ok)).collect();
    let missing: Vec<usize> = (0..units.len()).filter(|k| out[*k].is_none()).collect();
    let new: Vec<Unit> = missing.iter().map(|k| Unit { text: units[*k].text.clone(), cpp: units[*k].cpp }).collect();
    if !new.is_empty() {
        for (k, m) in missing.into_iter().zip(maker.compile(&new, flags, work)) {
            if let Ok(b) = &m {
                let _ = std::fs::write(place(&units[k]), b);
            }
            out[k] = Some(m);
        }
    }
    out.into_iter().map(|m| m.unwrap_or(Err("not compiled".into()))).collect()
}

/// What every try at a file has in common.
struct Tries<'a> {
    maker: &'a Maker,
    any: &'a Any,
    lifter: &'a Lifter,
    flags: &'a [String],
}

impl Tries<'_> {
    /// Compile what was written, and compare each with the original; its texts go with it.
    fn compare(&self, written: Vec<Written>, name: &dyn Fn(u32) -> String, out: &Path) -> (Vec<Done>, Vec<(u32, String)>) {
        let Self { maker, any, lifter: l, flags } = *self;
        if written.is_empty() {
            return (Vec::new(), Vec::new());
        }
        let _ = std::fs::create_dir_all(out);
        let units: Vec<Unit> = written.iter().filter_map(|w| Some(Unit { text: w.text.clone().ok()?, cpp: w.plus })).collect();
        let sources: Vec<(u32, String)> = written.iter().filter_map(|w| Some((w.entry, w.text.clone().ok()?))).collect();
        let mut made = compiled(maker, &units, flags, &out.join("work"));
        // One that doesn't compile with its callees may alone.
        let fine: Vec<usize> = (0..written.len()).filter(|k| written[*k].text.is_ok()).collect();
        let again: Vec<usize> = (0..made.len()).filter(|k| made[*k].is_err() && written[fine[*k]].alone.is_some()).collect();
        let units: Vec<Unit> = again.iter().filter_map(|k| Some(Unit { text: written[fine[*k]].alone.clone()?, cpp: written[fine[*k]].plus })).collect();
        if !units.is_empty() {
            for (k, m) in again.into_iter().zip(compiled(maker, &units, flags, &out.join("work"))) {
                made[k] = m;
            }
        }
        let mut made = made.into_iter();
        let mut done = Vec::new();
        for w in written {
            let mut d = Done { entry: w.entry, name: name(w.entry), near: None, does: None, why: String::new(), again: false };
            let file = out.join(source_name(&d.name));
            match w.text {
                Err(e) => d.why = format!("not written: {e}"),
                Ok(text) => {
                    let mut text = text;
                    match made.next().unwrap_or(Err("not compiled".into())) {
                        Err(e) => d.why = format!("doesn't compile: {}", first_line(&e)),
                        Ok(b) if std::env::var_os("SAMPLES_KEEP").is_some() && std::fs::write(file.with_extension("o"), &b).is_err() => {
                            d.why = "its object can't be kept".into();
                        }
                        Ok(b) => match laid::read(&b).ok().and_then(|l| l.into_iter().next()) {
                            None => d.why = "its object can't be read".into(),
                            Some(m) => {
                                let at = any.made_of(w.entry, &m);
                                d.near = at.and_then(|a| any.compare(w.entry, &m, a, l));
                                if let (Some(a), true) = (at, std::env::var_os("SAMPLES_SHOW").is_some()) {
                                    text.push_str(&beside(&any.laid, w.entry, &m, a, l));
                                }
                                if std::env::var_os("SAMPLES_RUN").is_some() {
                                    d.does = at.map(|a| running::compare(any, w.entry, &m, a));
                                }
                                if d.near.is_none() {
                                    d.why = at.map_or("it isn't in its object", |_| "its object's code can't be followed").into();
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
        (done, sources)
    }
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
        maker.link(&objects, true, flags, &[], &out.join("work"))
    });
    // One that isn't whole without others can't be linked alone, the original either.
    let said = said.map_err(|e| {
        if maker.link(std::slice::from_ref(bytes), true, flags, &[], &out.join("work")).is_ok() { e } else { "the original doesn't link alone either".into() }
    });
    let why = match said {
        Ok(b) => format!("links: {} bytes, {kept_count} functions as they were", b.len()),
        Err(e) => format!("doesn't link: {}", first_line(&e)),
    };
    done.push(Done { entry: 0, name: "(whole)".into(), near: None, does: None, why, again: false });
}

/// The functions of a finished program.
fn program(path: &str) -> Result<Vec<Laid>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let file = craft_anything_decompile::linked::read(&bytes, true)?;
    let l = lifter(mode(&file.laid)).ok_or("no processor definition")?;
    let mut found = file.functions(&l);
    // Those with names are its compiler's library, which is known by them as it is from outside.
    let (library, own): (Vec<_>, Vec<_>) = found.functions.drain(..).partition(|f| !f.name.is_empty());
    found.functions = own;
    let known: Vec<(u32, String)> = library.into_iter().map(|f| (f.at, f.name)).collect();
    // ARM code comes to Thumb code by way of `ldr ip, [pc, #4]; add ip, ip, pc; bx ip`.
    let over = |a: u32| {
        let w = |k: u32| found.image.u32(a + k);
        (w(0) == Some(0xe59f_c004) && w(4) == Some(0xe08c_c00f) && w(8) == Some(0xe12f_ff1c)).then(|| w(12))?.map(|d| a.wrapping_add(12).wrapping_add(d) & !1)
    };
    let name = |a: u32| known.iter().find(|k| k.0 == a).map(|k| k.1.clone());
    let by_way: Vec<(u32, String)> = found.functions.iter().filter_map(|f| Some((f.at, name(over(f.at)?)?))).collect();
    found.functions.retain(|f| !by_way.iter().any(|b| b.0 == f.at));
    println!("{} of the library, {} ways to it, {} others", known.len(), by_way.len(), found.functions.len());
    found.missing.extend(known.iter().cloned().chain(by_way));
    for f in found.functions.iter_mut().filter(|f| f.name.is_empty()) {
        f.name = format!("at_{:08x}", f.at);
    }
    Ok(vec![found])
}

/// Link the samples into one file with what they need of `others`, and read what came out with its
/// own names only for saying which function is which. `how` is `shared`, `static` or `program`;
/// `plain` are the samples' objects with code in them, for their functions' names.
fn together(
    maker: &Maker,
    (objects, plain): (&[Vec<u8>], &[Vec<u8>]),
    others: &[Vec<u8>],
    how: &str,
    flags: &[String],
    out: &Path,
) -> Result<Vec<Laid>, String> {
    if how == "static" {
        return laid::read(&maker.archive(objects, &out.join("work"))?);
    }
    let shared = how == "shared";
    // Windows' files have only the names they offer.
    let offered = |l: &Laid| {
        l.functions
            .iter()
            .filter(|f| !f.local)
            .map(|f| format!("/EXPORT:{}", f.name.strip_prefix('_').filter(|_| l.processor == "x86").unwrap_or(&f.name)))
            .collect::<Vec<_>>()
    };
    let read = || plain.iter().filter_map(|o| laid::read(o).ok()).flatten();
    let mut more: Vec<String> = if maker.id.starts_with("msvc") {
        // Two may have a function of one name; a sample more than one `main`.
        let all: BTreeSet<String> = read().flat_map(|l| offered(&l)).collect();
        all.into_iter().chain(["/FORCE:MULTIPLE".into(), "/FORCE:UNRESOLVED".into()]).collect()
    } else {
        vec!["-Wl,--allow-multiple-definition".into()]
    };
    // The linker's own flags, to see what each does.
    more.extend(std::env::var("SAMPLES_LINK_WITH").unwrap_or_default().split_whitespace().map(str::to_string));
    let bytes = maker.link(&[objects, others].concat(), shared, flags, &more, &out.join("work"))?;
    let named = linked::read(&bytes, true)?;
    let bare = linked::read(&bytes, false)?;
    let l = lifter(mode(&bare.laid)).ok_or("no processor definition")?;
    let names: std::collections::BTreeMap<u32, String> = named.laid.functions.iter().map(|f| (f.at, f.name.clone())).collect();
    let mut found = bare.functions(&l);
    let mine: BTreeSet<String> = plain.iter().filter_map(|o| laid::read(o).ok()).flatten().flat_map(|l| l.functions).map(|f| f.name).collect();
    let own: Vec<&laid::Named> = named.laid.functions.iter().filter(|f| mine.contains(&f.name) || mine.contains(&format!("_{}", f.name))).collect();
    let right = own.iter().filter(|f| found.functions.iter().any(|g| g.at == f.at)).count();
    let _ = std::fs::write(out.join("found.txt"), format!("{right} of {} functions found, {} in all\n", own.len(), found.functions.len()));
    // Those the linker brought aren't the sample's: they're called as what's outside is.
    let outside = |f: &laid::Named| !names.get(&f.at).is_some_and(|n| own.iter().any(|o| o.name == *n));
    found.missing.extend(found.functions.iter().filter(|f| outside(f)).map(|f| (f.at, format!("static_{:x}", f.at))));
    found.functions.retain_mut(|f| {
        let name = names.get(&f.at).filter(|n| own.iter().any(|o| o.name == **n));
        f.name = name.cloned().unwrap_or_default();
        name.is_some()
    });
    Ok(vec![found])
}

/// Files being decompiled, and since when.
static BUSY: Mutex<Vec<(String, Instant)>> = Mutex::new(Vec::new());

fn busy() -> MutexGuard<'static, Vec<(String, Instant)>> {
    BUSY.lock().unwrap_or_else(PoisonError::into_inner)
}

/// End the whole run when a file takes longer than any should: a loop that never ends would keep
/// a processor busy until someone noticed.
fn watch() {
    let most = std::env::var("SAMPLES_LIMIT").ok().and_then(|v| v.parse().ok()).unwrap_or(180);
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_secs(5));
            if let Some((file, _)) = busy().iter().find(|b| b.1.elapsed() > Duration::from_secs(most)) {
                println!("stuck: decompiling {file} took more than {most} s, so the run was ended");
                std::process::exit(3);
            }
        }
    });
}

fn main() {
    // One sample's work may start another's on the same stack.
    let _ = rayon::ThreadPoolBuilder::new().stack_size(64 << 20).build_global();
    let args: Vec<String> = std::env::args().skip(1).collect();
    watch();
    // Big functions go deep.
    let _ = rayon::ThreadPoolBuilder::new().stack_size(64 << 20).build_global();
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
    // What's decompiled is compiled a function at a time: nothing is left for the linker to do.
    let left = |f: &&String| f.starts_with("-I") || f.starts_with("/I") || f.starts_with("-flto") || *f == "/GL";
    let own: Vec<String> = all.iter().filter(|f| !left(f)).cloned().collect();
    let out = std::path::absolute(out).unwrap_or_else(|_| PathBuf::from(out));
    let units: Vec<Unit> =
        samples.iter().filter_map(|s| Some(Unit { text: std::fs::read_to_string(s).ok()?, cpp: Path::new(s).extension().is_some_and(|e| e != "c") })).collect();
    let mut objects = maker.compile(&units, &all, &out.join("work"));
    // As part of one linked file, with no names but those others can ask for, and with the files
    // of `SAMPLES_WITH` for what they need.
    let linked = std::env::var("SAMPLES_AS").ok().map(|how| {
        let text = |f: &str| Some(Unit { text: std::fs::read_to_string(f).ok()?, cpp: !f.ends_with(".c") });
        let with: Vec<Unit> = std::env::var("SAMPLES_WITH").unwrap_or_default().split(';').filter_map(text).collect();
        let others: Vec<Vec<u8>> = maker.compile(&with, &all, &out.join("work")).into_iter().flatten().collect();
        let own_objects: Vec<Vec<u8>> = std::mem::take(&mut objects).into_iter().flatten().collect();
        // What's left to the linker has no code yet.
        let later = all.iter().any(|f| f.starts_with("-flto") || f == "/GL");
        let plain: Vec<Vec<u8>> = if later { maker.compile(&units, &own, &out.join("work")).into_iter().flatten().collect() } else { own_objects.clone() };
        together(&maker, (&own_objects, &plain), &others, &how, &all, &out)
    });
    // Or a program that's there already, whose source nobody has.
    let linked = std::env::var("SAMPLES_PROGRAM").ok().map(|p| rayon::join(|| program(&p), || ()).0).or(linked);
    let whole = |r: Result<Vec<Laid>, String>| -> Vec<(String, Vec<Done>)> {
        let folder = out.join("all");
        let _ = std::fs::create_dir_all(&folder);
        let done = match r {
            // In the pool, whose threads have room for a whole program's functions.
            Ok(list) => rayon::join(|| list.iter().flat_map(|l| one(&maker, l, (&Vec::new(), false), &own, &folder)).collect(), || ()).0,
            Err(e) => vec![Done { entry: 0, name: "(all)".into(), near: None, does: None, why: format!("can't be linked: {e}"), again: false }],
        };
        vec![("all".into(), done)]
    };
    let apart: Vec<(String, Vec<Done>)> = samples
        .par_iter()
        .zip(objects)
        .zip(&units)
        .map(|((s, o), u)| {
            let stem = Path::new(s).file_stem().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default();
            let folder = out.join(&stem);
            let _ = std::fs::create_dir_all(&folder);
            let done = match o {
                Err(e) => vec![Done {
                    entry: 0,
                    name: format!("({stem})"),
                    near: None,
                    does: None,
                    why: format!("sample doesn't compile: {}", first_line(&e)),
                    again: false,
                }],
                Ok(b) => match laid::read(&b) {
                    Err(e) => vec![Done {
                        entry: 0,
                        name: format!("({stem})"),
                        near: None,
                        does: None,
                        why: format!("sample's object can't be read: {e}"),
                        again: false,
                    }],
                    Ok(list) => list.iter().flat_map(|l| one(&maker, l, (&b, u.cpp), &own, &folder)).collect(),
                },
            };
            (stem, done)
        })
        .collect();
    let results = linked.map_or(apart, whole);
    let mut total = (0, 0, 0, 0.0, 0);
    let second = results.iter().flat_map(|r| &r.1).filter(|d| d.again && d.near.as_ref().is_some_and(|n| n.exact)).count();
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
            let does = d.does.as_ref().map_or(String::new(), |v| format!("{v:?}"));
            lines.push_str(&format!("{stem}\t{}\t{}\t{:.3}\t{}\t{}\t{does}\n", d.name, if n.exact { "exact" } else { "-" }, n.share, n.instructions, d.why));
            if let Some(v) = &d.does {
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
    println!("  {second} of the exact ones by the second try");
    let mut whys: Vec<_> = whys.into_iter().collect();
    whys.sort_by_key(|w| std::cmp::Reverse(w.1));
    for (w, n) in whys.iter().take(12) {
        println!("  {n} x {w}");
    }
}

/// Code of the original and of what was made, side by side, with a mark where they differ.
fn beside(original: &Laid, entry: u32, made: &Laid, at: u32, l: &Lifter) -> String {
    /// Both are read at the same address, so that jumps inside them look the same.
    const AT: u64 = 0x10000;
    let list = |f: &Laid, at: u32| -> Vec<(String, String)> {
        let (code, mut k, mut out) = (f.image.read(at, f.extent(at) as usize).unwrap_or(&[]), 0, Vec::new());
        while (k as usize) < code.len() {
            let Some((t, n)) = l.text(&code[k as usize..], AT + u64::from(k)).filter(|t| t.1 > 0) else { break };
            let to = f.fixes.range(at + k..at + k + n).next().map(|x| x.1.name.clone().unwrap_or_else(|| "(own)".into()));
            // What a linker fills in is told by its name.
            let same = if to.is_some() { t.split(' ').next().unwrap_or("").to_string() } else { t.clone() };
            out.push((same, format!("{k:3x} {t}{}", to.map(|n| format!(" ; {n}")).unwrap_or_default())));
            k += n;
        }
        out
    };
    let (a, b) = (list(original, entry), list(made, at));
    let line = |k: usize| {
        let (x, y) = (a.get(k).cloned().unwrap_or_default(), b.get(k).cloned().unwrap_or_default());
        format!("// {} {:46} {}\n", if x.0 == y.0 { ' ' } else { '*' }, x.1, y.1)
    };
    (0..a.len().max(b.len())).map(line).collect()
}

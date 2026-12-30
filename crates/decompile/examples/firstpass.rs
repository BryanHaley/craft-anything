//! The decompiler on a split folder, for working on it:
//!
//! ```text
//! firstpass <split> list
//! firstpass <split> score <folder of <entry>.c or .cpp> [entries file]
//! firstpass <split> show <entry> [file]
//! firstpass <split> beside <program with what was made> <where each is> [entries file]
//! ```

mod beside;

use craft_anything_decompile::split::Split;
use craft_anything_decompile::{compiler::Unit, score};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize| args.get(i).map(String::as_str).unwrap_or_default();
    let mut split = Split::open(Path::new(arg(0))).unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(1);
    });
    if matches!(arg(1), "show" | "shows" | "write" | "search" | "ssa" | "fronted" | "hybrid" | "mend") {
        split.studied.know_objects();
    }
    match arg(1) {
        "list" => list(&split),
        "cover" => {
            let all = split.cover();
            for p in &all {
                println!("{:08x} {:08x} {:?} {:08x}", p.from, p.to, p.what, p.of);
            }
            eprintln!("{:?}", craft_anything_decompile::cover::totals(&all));
        }
        "score" => score_folder(&split, Path::new(arg(2)), arg(3)),
        "join" => join(&split, Path::new(arg(2)), Path::new(arg(3)), arg(4)),
        "check" => check(&split, Path::new(arg(2))),
        "link" => link(&split, Path::new(arg(2)), Path::new(arg(3))),
        "mend" => mend(&split, Path::new(arg(2))),
        "beside" => run_beside(&split, arg(2), arg(3), arg(4)),
        "show" => show(&split, arg(2), arg(3)),
        "shows" => shows(&split, arg(2), arg(3)),
        "write" => write(&split, Path::new(arg(2)), arg(3), arg(4).parse().unwrap_or(0)),
        "search" => look(&split, Path::new(arg(2)), arg(3), arg(4)),
        "first" => {
            let mut split = split;
            let start = std::time::Instant::now();
            let time = std::time::Duration::from_secs(arg(3).parse().unwrap_or(600));
            let r = craft_anything_decompile::first::first_pass(&mut split, &[], Path::new(arg(2)), time, false, &|exact, left, n| {
                eprintln!("{:5.0}s exact {exact} open {left} compiled {n}", start.elapsed().as_secs_f32());
                true
            });
            match r {
                Ok(r) => println!("{:?} flags {:?} in {} s", r.totals, r.flags, r.seconds),
                Err(e) => eprintln!("{e}"),
            }
        }
        "fronted" => {
            let r = craft_anything_decompile::search::fronted(&split, &entries(&split, arg(2)));
            for (e, r) in &r {
                match r {
                    Ok(n) => println!("{e:08x} ok {:.0} {} {} {}", 100.0 * n.share(), n.strict, n.out_of, n.exact),
                    Err(m) => println!("{e:08x} {m}"),
                }
            }
            println!("callers {} compiled {}", r.len(), r.iter().filter(|r| r.1.is_ok()).count());
        }
        "hybrid" => hybrid(&split, arg(2), arg(3), arg(4)),
        "dump" => dump(&split),
        "ssa" => linked(&split, arg(2)),
        "eh" => unwinding(&split),
        "shapes" => shapes(&split),
        "pcode" => pcode(&split, arg(2)),
        _ => eprintln!("list | score | show | pcode"),
    }
}

/// Whether each function made does what the original's does. `places` has a line for each: its entry,
/// where it is in `program`, and where its object starts and ends there.
fn run_beside(s: &Split, program: &str, places: &str, file: &str) {
    use rayon::prelude::*;
    let Some(image) = std::fs::read(program).ok().and_then(craft_anything_decompile::image::Image::pe) else { return eprintln!("{program} isn't a program") };
    let Some(own) = image.sections.last() else { return };
    let bytes = image.data.get(own.offset as usize..(own.offset + own.raw) as usize).unwrap_or_default().to_vec();
    let lines: Vec<Vec<u32>> = std::fs::read_to_string(places)
        .unwrap_or_default()
        .lines()
        .map(|l| l.split_whitespace().filter_map(|w| u32::from_str_radix(w, 16).ok()).collect())
        .collect();
    let doors = lines.iter().filter_map(|l| if let [at, e] = l[..] { Some((at, e)) } else { None }).collect();
    let known = std::sync::Arc::new(beside::Known::new(s, (own.va, bytes), doors));
    let want: std::collections::BTreeSet<u32> = entries(s, file).into_iter().collect();
    let made: Vec<beside::Made> = lines
        .iter()
        .filter_map(|n| {
            let [entry, at, from, to] = n[..] else { return None };
            want.contains(&entry).then_some(beside::Made { entry, at, object: from..to })
        })
        .collect();
    let mut counts: BTreeMap<beside::Verdict, usize> = BTreeMap::new();
    for (m, (v, ran, why)) in made.iter().zip(made.par_iter().map(|m| beside::compare(s, &known, m)).collect::<Vec<_>>()) {
        *counts.entry(v).or_default() += 1;
        println!("{:08x}\t{v:?}\t{ran}/{}\t{why}", m.entry, beside::TRIALS);
    }
    eprintln!("{counts:?}");
}

fn list(s: &Split) {
    let own = s.own();
    let mut n = 0;
    for e in &own {
        let f = &s.program.functions[e];
        let c = s.program.instructions(f).len();
        n += c;
        println!("{e:08x} {:08x} {c}", f.end);
    }
    eprintln!("functions {} instructions {n} all {}", own.len(), s.program.functions.len());
}

fn entries(s: &Split, file: &str) -> Vec<u32> {
    if file.is_empty() {
        s.own()
    } else {
        std::fs::read_to_string(file)
            .unwrap_or_default()
            .split_whitespace()
            .filter_map(|w| u32::from_str_radix(w, 16).ok())
            .filter(|e| s.program.functions.contains_key(e))
            .collect()
    }
}

fn score_folder(s: &Split, dir: &Path, file: &str) {
    let mut want = entries(s, file);
    want.retain(|e| !file.is_empty() || dir.join(format!("{e:08x}.cpp")).exists() || dir.join(format!("{e:08x}.c")).exists());
    let mut units = Vec::new();
    for e in &want {
        for (ext, cpp) in [("cpp", true), ("c", false)] {
            if let Ok(b) = std::fs::read(dir.join(format!("{e:08x}.{ext}"))) {
                units.push((*e, Unit { text: String::from_utf8_lossy(&b).into_owned(), cpp }));
                break;
            }
        }
    }
    let texts: Vec<Unit> = units.iter().map(|u| u.1.clone()).collect();
    let made = s.compiler.compile(&texts);
    let mut res = BTreeMap::new();
    for ((e, _), m) in units.iter().zip(made) {
        let r = match m {
            Ok(o) => s.score(*e, &o).ok_or_else(|| format!("no function for it: {:?}", o.functions().collect::<Vec<_>>())),
            Err(f) => Err(f.errors.first().map(|x| format!("{}: {}", x.0, x.1)).unwrap_or_default()),
        };
        res.insert(*e, r);
    }
    let hand: Vec<u32> = units.iter().filter(|u| u.1.text.contains("__asm {")).map(|u| u.0).collect();
    report(s, &want, &res, &hand);
}

/// Functions with assembly in them, `hand`, count in the totals but never as exact.
fn report(s: &Split, want: &[u32], res: &BTreeMap<u32, Result<score::Score, String>>, hand: &[u32]) {
    let (mut all, mut exact, mut near, mut strict, mut made, mut n) = (0, 0, 0, 0, 0, 0);
    for e in want {
        let size = s.target(*e).len();
        all += size;
        match res.get(e) {
            Some(Ok(r)) => {
                made += 1;
                let assembly = hand.contains(e);
                exact += usize::from(r.exact && !assembly);
                n += if r.exact && !assembly { size } else { 0 };
                near += usize::from(r.share() >= 0.8);
                strict += usize::from(r.strict_share() >= 0.8);
                println!(
                    "{e:08x} {size} {} {:.0} {:.0} {}",
                    if assembly {
                        "assembly"
                    } else if r.exact {
                        "exact"
                    } else {
                        "-"
                    },
                    100.0 * r.share(),
                    100.0 * r.strict_share(),
                    r.first
                );
            }
            Some(Err(m)) => println!("{e:08x} {size} error {m}"),
            None => println!("{e:08x} {size} missing"),
        }
    }
    let pc = |a: usize, b: usize| 100.0 * a as f64 / b.max(1) as f64;
    eprintln!(
        "functions {} compiled {made} exact {exact} ({:.1}%) | exact code {n}/{all} ({:.1}%) | 80%+ {near} ({:.1}%) | 80%+ strict {strict} ({:.1}%)",
        want.len(),
        pc(exact, want.len()),
        pc(n, all),
        pc(near, want.len()),
        pc(strict, want.len())
    );
}

fn show(s: &Split, entry: &str, file: &str) {
    let Ok(e) = u32::from_str_radix(entry, 16) else { return };
    let units: Vec<Unit> = if file.is_empty() { Vec::new() } else { vec![read(file)] };
    print!("{}", listing(s, e, s.compiler.compile(&units).pop()));
}

fn read(file: &str) -> Unit {
    Unit { text: std::fs::read_to_string(file).unwrap_or_default(), cpp: !file.ends_with(".c") }
}

/// The same for every source in a folder, into files in another.
fn shows(s: &Split, from: &str, to: &str) {
    let files: Vec<(u32, String)> = std::fs::read_dir(from)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|f| {
            let p = f.path();
            let e = u32::from_str_radix(p.file_stem()?.to_str()?, 16).ok()?;
            s.program.functions.contains_key(&e).then(|| (e, p.to_string_lossy().into_owned()))
        })
        .collect();
    let _ = std::fs::create_dir_all(to);
    for some in files.chunks(64) {
        let units: Vec<Unit> = some.iter().map(|f| read(&f.1)).collect();
        for ((e, _), r) in some.iter().zip(s.compiler.compile(&units)) {
            let _ = std::fs::write(Path::new(to).join(format!("{e:08x}.txt")), listing(s, *e, Some(r)));
        }
    }
}

fn listing(s: &Split, e: u32, made: Option<Result<craft_anything_decompile::object::Object, craft_anything_decompile::compiler::Failure>>) -> String {
    use iced_x86::{Formatter, IntelFormatter};
    let text = |i: &iced_x86::Instruction| {
        let mut f = IntelFormatter::new();
        f.options_mut().set_hex_prefix("0x");
        f.options_mut().set_hex_suffix("");
        f.options_mut().set_branch_leading_zeros(false);
        let mut o = String::new();
        f.format(i, &mut o);
        o
    };
    let a: Vec<(u32, String)> = s.target(e).tokens.iter().map(|t| (t.at, text(&t.text))).collect();
    let mut b = Vec::new();
    let mut out = String::new();
    match made {
        Some(Ok(o)) => {
            if let Some(c) = s.compiled(e, &o) {
                b = score::compiled_tokens(&c).iter().map(|t| (t.at, text(&t.text))).collect();
            }
            out += &format!("{:?}\n", s.score(e, &o));
        }
        Some(Err(f)) => out += &format!("{:?}\n", f.errors),
        None => {}
    }
    for i in 0..a.len().max(b.len()) {
        let line = |x: Option<&(u32, String)>| x.map(|x| format!("{:4x} {}", x.0, x.1)).unwrap_or_default();
        out += &format!("{:<58}{}\n", line(a.get(i)), line(b.get(i)));
    }
    out
}

fn pcode(s: &Split, entry: &str) {
    use craft_anything_decompile::pcode::{Lifter, Space, processor};
    let Some(f) = u32::from_str_radix(entry, 16).ok().and_then(|e| s.program.functions.get(&e)) else { return };
    let l = match processor("x86").map(Lifter::new) {
        Some(Ok(l)) => l,
        e => return eprintln!("{e:?}"),
    };
    let names: std::collections::HashMap<_, _> = l.registers().into_iter().collect();
    let name = |v: &craft_anything_decompile::pcode::Varnode| match v.space {
        Space::Register => names.get(v).cloned().unwrap_or_else(|| format!("r{:x}:{}", v.offset, v.size)),
        Space::Const => format!("{:x}:{}", v.offset, v.size),
        Space::Unique => format!("u{:x}:{}", v.offset, v.size),
        Space::Ram => format!("[{:x}]:{}", v.offset, v.size),
    };
    for i in s.program.instructions(f) {
        println!("{:x} {i}", i.ip32());
        match l.lift(s.program.image.from(i.ip32()).unwrap_or(&[]), i.ip()) {
            Ok((ops, _)) => {
                for o in ops {
                    println!(
                        "      {} = {:?} {}",
                        o.out.as_ref().map(name).unwrap_or_default(),
                        o.code,
                        o.ins.iter().map(&name).collect::<Vec<_>>().join(", ")
                    );
                }
            }
            Err(e) => println!("      {e}"),
        }
    }
}

fn shapes(s: &Split) {
    let sh = &s.shapes;
    for e in s.own() {
        println!("{e:08x} {:?} unbalanced={}", sh.protos.get(&e), sh.shapes.get(&e).is_some_and(|s| s.unbalanced));
    }
}

/// Decompile and score, leaving each function's source in a folder.
fn write(s: &Split, dir: &Path, file: &str, forms: u32) {
    let want = if let Some(one) = file.strip_prefix('=') { vec![u32::from_str_radix(one, 16).unwrap_or(0)] } else { entries(s, file) };
    let _ = std::fs::create_dir_all(dir);
    let start = std::time::Instant::now();
    let made = craft_anything_decompile::decompile_as(s, &want, forms);
    eprintln!("written in {:.1}s", start.elapsed().as_secs_f32());
    for (e, t) in &made {
        let _ = std::fs::write(dir.join(format!("{e:08x}.cpp")), t);
    }
    score_folder(s, dir, file.strip_prefix('=').map_or(file, |_| ""));
}

/// Whether each source does what the original's function does, once it's in the program: those that
/// can't be put there are left out.
fn behave(s: &Split, sources: &[(u32, String)]) -> BTreeMap<u32, (beside::Verdict, String)> {
    use rayon::prelude::*;
    let units: Vec<Unit> = sources.iter().map(|x| Unit { text: x.1.clone(), cpp: true }).collect();
    let made: Vec<(u32, Vec<u8>)> = sources.iter().zip(s.compiler.compile(&units)).filter_map(|(w, m)| Some((w.0, m.ok()?.bytes().to_vec()))).collect();
    let Some(j) = craft_anything_decompile::join::join(s, &s.program.image.data, &made) else { return BTreeMap::new() };
    let Some(image) = craft_anything_decompile::image::Image::pe(j.program) else { return BTreeMap::new() };
    let Some(own) = image.sections.last() else { return BTreeMap::new() };
    let bytes = image.data.get(own.offset as usize..(own.offset + own.raw) as usize).unwrap_or_default().to_vec();
    let known = std::sync::Arc::new(beside::Known::new(s, (own.va, bytes), j.doors));
    j.places
        .into_par_iter()
        .map(|(entry, (at, object))| {
            let (v, _, why) = beside::compare(s, &known, &beside::Made { entry, at, object });
            (entry, (v, why))
        })
        .collect()
}

/// Write again each function of a folder that doesn't do what the original's does, in other ways,
/// until one does.
fn mend(s: &Split, dir: &Path) {
    use craft_anything_decompile::raise::{ACCESSORS, APART, BEFORE, COMPARED, REPEATED, SAME};
    let all: Vec<(u32, String)> = s.own().into_iter().filter_map(|e| Some((e, std::fs::read_to_string(dir.join(format!("{e:08x}.cpp"))).ok()?))).collect();
    let now = behave(s, &all);
    let mut open: Vec<u32> = now.iter().filter(|x| x.1.0 == beside::Verdict::Different).map(|x| *x.0).collect();
    println!("{} of {} do something else", open.len(), now.len());
    let w = craft_anything_decompile::Writer::new(s);
    let forms = [0, BEFORE, REPEATED, ACCESSORS, COMPARED, APART, SAME, BEFORE | REPEATED];
    for (forms, objects) in forms.iter().map(|f| (*f, true)).skip(1).chain(forms.iter().map(|f| (*f, false))) {
        let made = w.write(&open, forms, objects);
        let good = behave(s, &made);
        for (e, text) in &made {
            if good.get(e).is_some_and(|g| g.0 == beside::Verdict::Same) {
                let _ = std::fs::write(dir.join(format!("{e:08x}.cpp")), text);
                println!("{e:08x} is right with forms {forms}{}", if objects { "" } else { " and its objects as calls" });
                open.retain(|x| x != e);
            }
        }
    }
    for e in &open {
        println!("{e:08x} is still wrong: {}", now[e].1);
    }
}

/// The original with every function of a folder of sources in it that can be:
/// `join <folder> <program to write> [functions to leave as they are]`.
fn join(s: &Split, dir: &Path, out: &Path, file: &str) {
    let leave = if file.is_empty() { Vec::new() } else { entries(s, file) };
    let want: Vec<(u32, Unit)> = s
        .own()
        .into_iter()
        .filter(|e| !leave.contains(e))
        .filter_map(|e| Some((e, Unit { text: std::fs::read_to_string(dir.join(format!("{e:08x}.cpp"))).ok()?, cpp: true })))
        .collect();
    let texts: Vec<Unit> = want.iter().map(|u| u.1.clone()).collect();
    let made: Vec<(u32, Vec<u8>)> = want.iter().zip(s.compiler.compile(&texts)).filter_map(|(w, m)| Some((w.0, m.ok()?.bytes().to_vec()))).collect();
    let Some(made) = craft_anything_decompile::join::join(s, &s.program.image.data, &made) else { return eprintln!("there's no room for a section") };
    for (e, why) in &made.left {
        println!("{e:08x} {why}");
    }
    println!("{} of {} functions are ours", made.places.len(), s.own().len());
    let mut places: String = made.places.iter().map(|(e, (at, o))| format!("{e:x} {at:x} {:x} {:x}\n", o.start, o.end)).collect();
    places.extend(made.doors.iter().map(|(at, e)| format!("{at:x} {e:x}\n")));
    if let Err(e) = std::fs::write(out, &made.program).and_then(|()| std::fs::write(out.with_extension("places"), places)) {
        eprintln!("{e}");
    }
}

/// What a folder of sources names and works out otherwise than the original, over the whole program.
fn check(s: &Split, dir: &Path) {
    use craft_anything_decompile::{fractions, things};
    let want: Vec<(u32, Unit)> = s
        .own()
        .into_iter()
        .filter_map(|e| Some((e, Unit { text: std::fs::read_to_string(dir.join(format!("{e:08x}.cpp"))).ok()?, cpp: true })))
        .collect();
    let texts: Vec<Unit> = want.iter().map(|u| u.1.clone()).collect();
    let (mut all, mut exact, mut made) = (BTreeMap::new(), BTreeSet::new(), BTreeMap::new());
    for ((e, _), m) in want.iter().zip(s.compiler.compile(&texts)) {
        let Ok(o) = m else { continue };
        let Some(c) = s.compiled(*e, &o) else { continue };
        if s.score(*e, &o).is_some_and(|n| n.exact) {
            exact.insert(*e);
        }
        all.insert(*e, things::uses(&s.target(*e), &c));
        made.insert(*e, c);
    }
    let (settled, clashes) = things::settle(&all, &exact);
    println!("{} names, {} of them for several places", settled.len(), clashes.len());
    for c in &clashes {
        println!("name {} {:x?}", c.name, c.places);
    }
    let theirs = |i: &iced_x86::Instruction| {
        let at = i.memory_displacement32();
        let none = i.memory_base() == iced_x86::Register::None && i.memory_index() == iced_x86::Register::None;
        let fixed = s.program.image.section(at).is_some_and(|s| !s.writable);
        let b = s.program.image.read(at, i.memory_size().size()).filter(|_| none && fixed)?;
        if let Ok(b) = b.try_into() { Some(f64::from(f32::from_le_bytes(b))) } else { Some(f64::from_le_bytes(b.try_into().ok()?)) }
    };
    let (mut others, mut sums) = (0, 0);
    for (e, c) in made.iter().filter(|m| !exact.contains(m.0)) {
        let Some(f) = s.program.functions.get(e) else { continue };
        let o = things::other(&s.program, f, &s.target(*e), c, &settled);
        if !o.is_none() {
            others += 1;
            println!("uses {e:08x} {o:x?}");
        }
        let code: Vec<_> = craft_anything_decompile::score::compiled_tokens(c).iter().map(|t| t.text).collect();
        let ours = |i: &iced_x86::Instruction| {
            let at = (i.ip32()..i.next_ip32()).find_map(|o| c.refs.get(&o))?;
            let craft_anything_decompile::object::Refers::Symbol { content, name, .. } = &at.0 else { return None };
            let size = i.memory_size().size();
            let b = match content {
                Some(b) => b.get(..size)?.to_vec(),
                None => {
                    let at = settled.get(name).copied().filter(|a| s.program.image.section(*a).is_some_and(|s| !s.writable))?;
                    s.program.image.read(at, size)?.to_vec()
                }
            };
            if let Ok(b) = <[u8; 4]>::try_from(&b[..]) { Some(f64::from(f32::from_le_bytes(b))) } else { Some(f64::from_le_bytes(b.try_into().ok()?)) }
        };
        let (a, b) = fractions::unlike(&fractions::made(&s.program.instructions(f), &theirs), &fractions::made(&code, &ours));
        if !a.is_empty() || !b.is_empty() {
            sums += 1;
            println!("sums {e:08x} {a:?} {b:?}");
        }
    }
    println!("{others} functions use other things, {sums} work fractions out in another order; {} are the same", exact.len());
}

/// Put a folder of sources together with the toolchain's own linker, and nothing of the original's:
/// `link <folder> <program to write>`.
fn link(s: &Split, dir: &Path, out: &Path) {
    use craft_anything_decompile::whole;
    let want: Vec<(u32, Unit)> = s
        .own()
        .into_iter()
        .filter_map(|e| Some((e, Unit { text: std::fs::read_to_string(dir.join(format!("{e:08x}.cpp"))).ok()?, cpp: true })))
        .collect();
    let texts: Vec<Unit> = want.iter().map(|u| u.1.clone()).collect();
    let made: Vec<(u32, Vec<u8>)> = want.iter().zip(s.compiler.compile(&texts)).filter_map(|(w, m)| Some((w.0, m.ok()?.bytes().to_vec()))).collect();
    let mut libraries = s.libraries.clone();
    let mut kit = whole::kit(s, &made, &libraries);
    // What a library's function is called says what those it calls are.
    while libraries.look(&s.program, &kit.unnamed, 5) > 0 {
        kit = whole::kit(s, &made, &libraries);
    }
    for (e, why) in &kit.left {
        println!("{e:08x} {why}");
    }
    println!("{} objects; nothing is known of {:?}", kit.objects.len(), kit.nothing);
    println!("nothing names {:x?}", kit.unnamed);
    let work = out.with_extension("link");
    let _ = std::fs::remove_dir_all(&work);
    if std::fs::create_dir_all(&work).is_err() {
        return eprintln!("{} can't be made", work.display());
    }
    let mut said = format!(
        "/NOLOGO /OUT:\"{}\" /MAP:\"{}\" /BASE:{:#x} /FIXED /SUBSYSTEM:WINDOWS /OPT:NOREF /OPT:NOICF /NODEFAULTLIB /FORCE:UNRESOLVED\n",
        out.display(),
        out.with_extension("map").display(),
        s.program.image.base
    );
    let mut put = |name: String, b: &[u8]| {
        said.push_str(&format!("{name}\n"));
        std::fs::write(work.join(name), b)
    };
    let mut done = put("rest.obj".into(), &kit.rest);
    for (e, b) in &kit.objects {
        done = done.and_then(|()| put(format!("{e:08x}.obj"), b));
    }
    for f in &libraries.files {
        said.push_str(&format!("\"{}\"\n", f.display()));
    }
    said.push_str("kernel32.lib user32.lib gdi32.lib advapi32.lib ole32.lib winmm.lib uuid.lib\n");
    if let Err(e) = done.and_then(|()| std::fs::write(work.join("all.rsp"), said)) {
        return eprintln!("{e}");
    }
    let bin = s.compiler.program.with_file_name("LINK.EXE");
    let libs: Vec<String> = s.compiler.include.iter().filter_map(|i| Some(i.parent()?.join("lib").display().to_string())).collect();
    match std::process::Command::new(bin).arg("@all.rsp").current_dir(&work).env("LIB", libs.join(";")).output() {
        Ok(o) => println!("{}\n{}", o.status, String::from_utf8_lossy(&o.stdout)),
        Err(e) => eprintln!("{e}"),
    }
    // Where everything is now: `original new`, and `c` for a function that has other code.
    let same: Vec<u32> = made.iter().filter(|m| craft_anything_decompile::object::Object::read(m.1.clone()).is_some_and(|o| s.score(m.0, &o).is_some_and(|n| n.exact))).map(|m| m.0).collect();
    let text = std::fs::read_to_string(out.with_extension("map")).unwrap_or_default();
    let mut places: BTreeMap<u32, String> = BTreeMap::new();
    for l in text.lines() {
        let p: Vec<&str> = l.split_whitespace().collect();
        if let [_, name, at, ..] = p[..]
            && let Some(old) = kit.names.get(name)
            && at.len() == 8
        {
            let other = s.program.functions.contains_key(old) && !same.contains(old) && name.starts_with("_at_");
            places.insert(*old, format!("{old:x} {at}{}\n", if other { " c" } else { "" }));
        }
    }
    // Calls in a function that has other code are where they were, in it.
    for (e, b) in made.iter().filter(|m| !same.contains(&m.0) && s.shapes.protos.get(&m.0).is_none_or(|p| p.chosen == 0)) {
        let new = places.get(e).and_then(|l| u32::from_str_radix(l.split_whitespace().nth(1)?, 16).ok());
        let (Some(new), Some(f)) = (new, s.program.functions.get(e)) else { continue };
        let Some(c) = craft_anything_decompile::object::Object::read(b.clone()).and_then(|o| s.compiled(*e, &o)) else { continue };
        for (was, is) in craft_anything_decompile::things::calls(f, &s.target(*e), &c).into_iter().filter(|c| c.0 > 0) {
            places.insert(e + was, format!("{:x} {:x}\n", e + was, new + is));
            places.entry(e + was + 5).or_insert_with(|| format!("{:x} {:x} c\n", e + was + 5, new + is + 5));
        }
    }
    if let Err(e) = std::fs::write(out.with_extension("places"), places.into_values().collect::<String>()) {
        eprintln!("{e}");
    }
}

/// What native_reasm_hybrid takes to build the exact ones of a folder of sources:
/// `hybrid <folder> <split's absolute path> <file to write>`.
fn hybrid(s: &Split, dir: &str, folder: &str, out: &str) {
    let dir = std::fs::canonicalize(dir).unwrap_or_default().to_string_lossy().trim_start_matches(r"\\?\").to_string();
    let want: Vec<(u32, Unit)> = s
        .own()
        .into_iter()
        .filter_map(|e| Some((e, Unit { text: std::fs::read_to_string(Path::new(&dir).join(format!("{e:08x}.cpp"))).ok()?, cpp: true })))
        .collect();
    let texts: Vec<Unit> = want.iter().map(|u| u.1.clone()).collect();
    let (mut functions, mut symbols) = (Vec::new(), BTreeMap::new());
    for ((e, Unit { text, .. }), m) in want.iter().zip(s.compiler.compile(&texts)) {
        let Ok(o) = m else { continue };
        if s.score(*e, &o).is_some_and(|n| n.exact) && !text.contains("__asm {") {
            let Some(name) = o.functions().find(|n| score::address_in(n) == Some(*e)).or_else(|| o.functions().next()) else { continue };
            functions.push(serde_json::json!({ "entry": format!("{e:#x}"), "source": format!(r"{dir}\{e:08x}.cpp"), "symbol": craft_anything_decompile::first::spelled(name) }));
            symbols.extend(s.places(*e, &o).into_iter().flatten().map(|(n, a)| (n, format!("{a:#x}"))));
        }
    }
    eprintln!("{} functions, {} names", functions.len(), symbols.len());
    let v = serde_json::json!({ "folder": folder, "functions": functions, "symbols": symbols, "seconds": 7200 });
    let _ = std::fs::write(out, v.to_string());
}

/// Search for the best source of each function: `search <folder> [entries] [minutes]`.
fn look(s: &Split, dir: &Path, file: &str, minutes: &str) {
    use craft_anything_decompile::search::{Limits, search};
    let want = if let Some(one) = file.strip_prefix('=') { vec![u32::from_str_radix(one, 16).unwrap_or(0)] } else { entries(s, file) };
    let _ = std::fs::create_dir_all(dir);
    let start = std::time::Instant::now();
    let limits = Limits { time: std::time::Duration::from_secs(60 * minutes.parse().unwrap_or(10)), ..Limits::default() };
    let made = search(s, &want, limits, &|exact, left, n| {
        eprintln!("{:5.0}s exact {exact} open {left} compiled {n}", start.elapsed().as_secs_f32());
        true
    });
    let mut res = BTreeMap::new();
    let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
    eprintln!("after callees: {}", made.iter().filter(|f| f.text.contains("__declspec(noinline)")).count());
    let hand: Vec<u32> = made.iter().filter(|f| f.text.contains("__asm {")).map(|f| f.entry).collect();
    for f in made {
        let _ = std::fs::write(dir.join(format!("{:08x}.cpp", f.entry)), &f.text);
        for m in &f.moves {
            *kinds.entry(format!("{:?}", m.kind)).or_default() += 1;
        }
        for r in &f.rewrites {
            *kinds.entry(format!("text: {}", r.split(':').next().unwrap_or_default())).or_default() += 1;
        }
        res.insert(f.entry, f.score.ok_or(f.error));
    }
    report(s, &want, &res, &hand);
    eprintln!("{kinds:?}");
}

/// Every function's instructions, one function a line.
fn dump(s: &Split) {
    for e in s.own() {
        let list: Vec<String> = s.program.instructions(&s.program.functions[&e]).iter().map(ToString::to_string).collect();
        println!("{e:08x} {}", list.join("; "));
    }
}

/// A function's linked P-code: what's live, block by block.
fn linked(s: &Split, entry: &str) {
    use craft_anything_decompile::{pcode, ssa};
    let Some(f) = u32::from_str_radix(entry, 16).ok().and_then(|e| s.program.functions.get(&e)) else { return };
    let Some(Ok(l)) = pcode::processor("x86").map(pcode::Lifter::new) else { return };
    println!("{:?}", ssa::Regs::new(&l));
    let guard = s.shapes.shapes.get(&f.entry).and_then(|h| craft_anything_decompile::guard::Guard::read(&s.program, f, h));
    println!("{guard:x?}");
    let Some(x) = ssa::build(&s.program, f, &s.shapes, &l, guard.as_ref()) else { return };
    println!("objects {:?} guarded {} zeroed {:?} {:?}", x.objects, x.guarded, x.zeroed, s.shapes.protos.get(&f.entry));
    let live = x.live();
    for (b, k) in x.blocks.iter().enumerate() {
        println!("block {b} {:x} from {:?}", k.start, k.preds);
        for (i, n) in x.nodes.iter().enumerate() {
            if n.block as usize == b && live[i] {
                println!("  {i}:{} = {:?} {:?}   @{:x}", n.size, n.kind, n.ins, n.addr);
            }
        }
        println!("  {:?}", k.end);
    }
}

/// Every function with an exception frame, and what each of its states cleans up.
fn unwinding(s: &Split) {
    for e in s.own() {
        let code = s.program.instructions(&s.program.functions[&e]);
        let Some(h) = code.iter().take(12).find(|i| i.mnemonic() == iced_x86::Mnemonic::Push && s.program.exceptions.contains_key(&i.immediate32())) else {
            continue;
        };
        let t = &s.program.exceptions[&h.immediate32()];
        println!("{e:08x} {} tries {}", code.len(), t.tries.len());
        for (k, (to, at)) in t.unwind.iter().enumerate() {
            let mut text = Vec::new();
            if *at != 0
                && let Some(b) = s.program.image.from(*at)
            {
                for i in craft_anything_decompile::program::decode(&b[..b.len().min(80)], *at) {
                    text.push(i.to_string());
                    if matches!(i.flow_control(), iced_x86::FlowControl::Return | iced_x86::FlowControl::UnconditionalBranch) {
                        break;
                    }
                }
            }
            println!("   {k} -> {to} {at:x}: {}", text.join("; "));
        }
    }
}

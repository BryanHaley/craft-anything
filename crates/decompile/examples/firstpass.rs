//! The decompiler on a split folder, for working on it:
//!
//! ```text
//! firstpass <split> list
//! firstpass <split> score <folder of <entry>.c or .cpp> [entries file]
//! firstpass <split> show <entry> [file]
//! ```

use craft_anything_decompile::split::Split;
use craft_anything_decompile::{compiler::Unit, score};
use std::collections::BTreeMap;
use std::path::Path;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize| args.get(i).map(String::as_str).unwrap_or_default();
    let split = Split::open(Path::new(arg(0))).unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(1);
    });
    match arg(1) {
        "list" => list(&split),
        "score" => score_folder(&split, Path::new(arg(2)), arg(3)),
        "show" => show(&split, arg(2), arg(3)),
        _ => eprintln!("list | score | show"),
    }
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
    if file.is_empty() { s.own() } else { std::fs::read_to_string(file).unwrap_or_default().split_whitespace().filter_map(|w| u32::from_str_radix(w, 16).ok()).filter(|e| s.program.functions.contains_key(e)).collect() }
}

fn score_folder(s: &Split, dir: &Path, file: &str) {
    let want = entries(s, file);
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
    report(s, &want, &res);
}

fn report(s: &Split, want: &[u32], res: &BTreeMap<u32, Result<score::Score, String>>) {
    let (mut all, mut exact, mut near, mut strict, mut made, mut n) = (0, 0, 0, 0, 0, 0);
    for e in want {
        let size = s.target(*e).len();
        all += size;
        match res.get(e) {
            Some(Ok(r)) => {
                made += 1;
                exact += usize::from(r.exact);
                n += if r.exact { size } else { 0 };
                near += usize::from(r.share() >= 0.8);
                strict += usize::from(r.strict_share() >= 0.8);
                println!("{e:08x} {size} {} {:.0} {:.0} {}", if r.exact { "exact" } else { "-" }, 100.0 * r.share(), 100.0 * r.strict_share(), r.first);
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
    use iced_x86::{Formatter, IntelFormatter};
    let Ok(e) = u32::from_str_radix(entry, 16) else { return };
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
    if !file.is_empty() {
        let unit = Unit { text: std::fs::read_to_string(file).unwrap_or_default(), cpp: !file.ends_with(".c") };
        match s.compiler.compile(&[unit]).pop() {
            Some(Ok(o)) => {
                if let Some(c) = s.compiled(e, &o) {
                    b = score::compiled_tokens(&c).iter().map(|t| (t.at, text(&t.text))).collect();
                }
                println!("{:?}", s.score(e, &o));
            }
            Some(Err(f)) => println!("{:?}", f.errors),
            None => {}
        }
    }
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (a.get(i), b.get(i));
        let line = |x: Option<&(u32, String)>| x.map(|x| format!("{:4x} {}", x.0, x.1)).unwrap_or_default();
        println!("{:<58}{}", line(x), line(y));
    }
}

//! Which compiler and flags made a file, and what in it no compiler made; nothing is written but
//! the report: `report <file> <compilers folder> [work folder] [date]`. Without a folder to work in, no
//! compiler is started, and `-` is none too; the date is when the file was made, if that's known. [`Compilers::read`] says what the folder holds.

use craft_anything_decompile::report::{Compilers, Trying, When, report};
use std::path::Path;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [file, folder, rest @ ..] = &args[..] else { return eprintln!("report <file> <compilers folder> [work folder] [date]") };
    let _ = rayon::ThreadPoolBuilder::new().stack_size(64 << 20).build_global();
    let when = When { stated: rest.get(1).cloned(), ..When::of(Path::new(file)) };
    let work = rest.first().filter(|w| *w != "-").map(|w| std::path::absolute(w).unwrap_or_else(|_| w.into()));
    let trying = work.as_ref().map(|w| Trying { work: w, stop: &|| false });
    let made = Compilers::read(Path::new(folder)).and_then(|c| report(&std::fs::read(file).map_err(|e| e.to_string())?, &c, &when, trying.as_ref()));
    match made {
        Ok(r) => println!("{}", serde_json::to_string_pretty(&r).unwrap_or_default()),
        Err(e) => eprintln!("{file}: {e}"),
    }
}

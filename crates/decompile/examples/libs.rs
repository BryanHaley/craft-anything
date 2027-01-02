//! What of a compiler's own libraries a linked program holds: `libs PROGRAM FOLDER`.

use craft_anything_decompile::{brought, linked};
use std::path::Path;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let file = linked::read(&std::fs::read(&a[0])?, true)?;
    let found = (if a.len() > 2 { brought::all } else { brought::find })(&file.laid, &brought::archives(Path::new(&a[1])));
    for b in &found {
        let names: Vec<&str> = b.functions.iter().map(|f| f.name.as_str()).collect();
        println!(
            "{:x} {:5}{} {} {} {}",
            b.at,
            b.size,
            if b.copied { "c" } else { " " },
            b.archive.file_name().unwrap_or_default().to_string_lossy(),
            b.member.rsplit(['\\', '/']).next().unwrap_or_default(),
            names.join(" ")
        );
    }
    Ok(())
}

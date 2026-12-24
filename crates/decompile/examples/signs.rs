//! What each function of some object files says of having been written by hand or changed to be
//! hard to read: `signs <object or library>...`.

use craft_anything_decompile::any::{Any, lifter, mode};
use craft_anything_decompile::laid;
use craft_anything_decompile::language::PLAIN;

fn main() {
    for file in std::env::args().skip(1) {
        let list = match std::fs::read(&file).map_err(|e| e.to_string()).and_then(|b| laid::read(&b)) {
            Ok(l) => l,
            Err(e) => {
                println!("{file}\t-\tunread\t{e}");
                continue;
            }
        };
        for l in list {
            let Some(s) = lifter(mode(&l)) else { continue };
            let names: Vec<(u32, String)> = l.functions.iter().map(|f| (f.at, f.name.clone())).collect();
            let Some(any) = Any::new(l.stripped(), None, PLAIN, &s) else { continue };
            for (at, n) in names {
                let x = any.signs(at, &s);
                let kind = if !x.shield.is_empty() {
                    "protected"
                } else if !x.hand.is_empty() {
                    "by hand"
                } else if !x.watch.is_empty() {
                    "watches"
                } else {
                    "compiled"
                };
                println!("{file}\t{n}\t{kind}\t{}", [x.shield, x.hand, x.watch].concat().join("; "));
            }
        }
    }
}

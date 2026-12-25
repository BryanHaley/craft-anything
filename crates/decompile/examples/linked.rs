//! A function's linked values, block by block, and its source: `linked <manifest.json> "<flags>"
//! <object> <function>`. With `*` for the function, how long each one's source takes.

use craft_anything_decompile::any::{Any, lifter, mode};
use craft_anything_decompile::laid;
use craft_anything_decompile::maker::Maker;
use std::path::Path;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [manifest, flags, object, name] = &args[..] else { return eprintln!("linked <manifest.json> \"<flags>\" <object> <function>") };
    let (Ok(maker), Ok(bytes)) = (Maker::read(Path::new(manifest)), std::fs::read(object)) else { return eprintln!("can't read those") };
    let flags: Vec<String> = flags.split_whitespace().map(str::to_string).collect();
    let Some(l) = laid::read(&bytes).ok().and_then(|l| l.into_iter().next()) else { return eprintln!("no object") };
    let Some(s) = lifter(mode(&l)) else { return eprintln!("no processor definition") };
    let Some(made) = Any::made_by(l.clone().stripped(), maker.abi.as_deref(), maker.language(l.processor), maker.habits(&flags), &s) else {
        return eprintln!("no convention");
    };
    if name == "*" {
        for f in &l.functions {
            println!("{}", f.name);
            let start = std::time::Instant::now();
            let n = made.alone(f.at, &s).map_or(0, |t| t.len());
            println!("    {n} characters in {} ms", start.elapsed().as_millis());
        }
        return;
    }
    let Some(entry) = l.functions.iter().find(|f| f.name == *name).map(|f| f.at) else { return eprintln!("no such function") };
    let Some(x) = made.linked(entry, &s) else { return eprintln!("it can't be followed") };
    let live = x.live();
    for (b, k) in x.blocks.iter().enumerate() {
        println!("block {b} at {:x}, from {:?}", k.start, k.preds);
        for (id, n) in x.nodes.iter().enumerate().filter(|(id, n)| n.block as usize == b && live[*id] && x.resolve(*id as u32) == *id as u32) {
            println!("  {:x} n{id}:{} = {:?} {:?}", n.addr, n.size, n.kind, n.ins.iter().map(|i| x.resolve(*i)).collect::<Vec<_>>());
        }
        println!("  {:?}", k.end);
    }
    println!("objects {:?}", x.objects);
    println!("{}", made.alone(entry, &s).unwrap_or_else(|e| e));
}

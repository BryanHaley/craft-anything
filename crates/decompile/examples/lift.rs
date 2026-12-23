//! An instruction's P-code: `lift <processor> <address> <bytes in hex>`.

use craft_anything_decompile::pcode::{Lifter, processor};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize| args.get(i).map(String::as_str).unwrap_or_default();
    let Some(l) = processor(arg(0)).and_then(|p| Lifter::new(p).ok()) else { return eprintln!("no such processor") };
    let mut at = u64::from_str_radix(arg(1), 16).unwrap_or(0);
    let hex = arg(2);
    let bytes: Vec<u8> = (0..hex.len() / 2).filter_map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()).collect();
    let names = l.registers();
    let mut from = 0;
    while from < bytes.len() {
        match l.lift(&bytes[from..], at) {
            Ok((ops, n)) => {
                println!("{at:x} {n}");
                for o in ops {
                    let name = |v: &craft_anything_decompile::pcode::Varnode| {
                        names.iter().find(|r| r.0 == *v).map_or_else(|| format!("{:?}:{:x}:{}", v.space, v.offset, v.size), |r| r.1.clone())
                    };
                    println!("    {} = {:?} {}", o.out.as_ref().map(name).unwrap_or_default(), o.code, o.ins.iter().map(name).collect::<Vec<_>>().join(", "));
                }
                from += n as usize;
                at += u64::from(n);
            }
            Err(e) => return println!("{e}"),
        }
    }
}

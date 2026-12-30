//! Every byte of the code is said to be something.

use craft_anything_decompile::cover::{What, cover, starts, totals};
use craft_anything_decompile::image::{Image, Section};
use craft_anything_decompile::program::Program;
use std::collections::{BTreeMap, BTreeSet};

const BASE: u32 = 0x40_1000;

fn image(code: &[u8]) -> Image {
    let n = code.len() as u32;
    let text = Section { name: ".text".into(), va: BASE, size: n, offset: 0, raw: n, code: true, writable: false };
    Image { data: code.to_vec(), base: 0x40_0000, sections: vec![text], ..Image::default() }
}

/// Three functions, the last two missed, and a table of numbers.
fn sample() -> Vec<u8> {
    let mut code = vec![0x33, 0xc0, 0xc3]; // xor eax, eax; ret
    code.resize(16, 0xcc);
    code.extend([0x8b, 0x44, 0x24, 0x04, 0x40, 0xc3]); // mov eax, [esp+4]; inc eax; ret
    code.resize(32, 0x90);
    code.extend([0x85, 0xc9, 0x74, 0x01, 0xc3, 0x41, 0xc3]); // test ecx, ecx; je; ret; inc ecx; ret
    code.resize(48, 0xcc);
    code.extend((0..8u32).flat_map(u32::to_le_bytes));
    code
}

#[test]
fn functions_a_split_missed_are_found_and_every_byte_is_something() {
    let one = BTreeSet::from([BASE]);
    let p = Program::new(image(&sample()), &one, BTreeMap::new());
    let found = starts(&p);
    assert!(found.contains(&(BASE + 16)) && found.contains(&(BASE + 32)), "{found:x?}");
    assert!(!found.contains(&(BASE + 48)), "numbers aren't code: {found:x?}");
    let p = Program::new(image(&sample()), &one.union(&found).copied().collect(), BTreeMap::new());
    let all = cover(&p, &|e| e == BASE);
    assert!(all.windows(2).all(|w| w[0].to == w[1].from), "{all:x?}");
    let n = totals(&all);
    assert_eq!(n.values().sum::<u32>() as usize, sample().len());
    assert_eq!(n.get(&What::Unknown), None, "{all:x?}");
    assert!(n.contains_key(&What::Library) && n.contains_key(&What::Table));
}

#[test]
fn what_nobody_can_explain_is_said() {
    let mut code = vec![0xc3];
    code.resize(16, 0xcc);
    // Not instructions that end anywhere, nor mostly zeros.
    code.extend([0x0f, 0xff, 0xd6, 0xd6, 0x0f, 0xff, 0x17, 0x99, 0x0f, 0xff, 0x23, 0x71]);
    let p = Program::new(image(&code), &BTreeSet::from([BASE]), BTreeMap::new());
    assert!(cover(&p, &|_| false).iter().any(|c| c.what == What::Unknown && c.from == BASE + 16));
}

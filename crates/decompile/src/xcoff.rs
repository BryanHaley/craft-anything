//! The object files of Apple's and Symantec's PowerPC compilers for the Mac (XCOFF): everything
//! in them is in pieces of its own, and all data is reached through a table of addresses.

use crate::field::{Form, Order, elf};
use crate::image::Section;
use crate::laid::{self, Fix, Laid, Named};
use std::collections::BTreeMap;

const ORDER: Order = Order { big: true };
/// How far past the start of the table its register points: entries are found on both sides of it.
const MIDDLE: u32 = 0x7ff0;

/// What a piece is ([`Piece::kind`]).
const CODE: u8 = 0;
const FIXED: u8 = 1;
const ENTRY: u8 = 3;
const GLUE: u8 = 6;
const BARE: u8 = 9;
const DESCRIBES: u8 = 10;
const ANCHOR: u8 = 15;
const ENTRY_DATA: u8 = 16;

/// A piece of code or data.
#[derive(Debug, Clone, Default)]
struct Piece {
    name: String,
    at: u32,
    size: u32,
    align: u32,
    kind: u8,
    /// Only room, with nothing in the file.
    room: bool,
    outside: bool,
    local: bool,
}

struct Relocation {
    at: u32,
    symbol: usize,
    kind: u8,
}

pub fn is(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0x01, 0xdf]) && bytes.len() > 20
}

/// A code symbol's name has a dot in front of it.
fn plain(name: &str) -> &str {
    name.strip_prefix('.').filter(|n| !n.is_empty()).unwrap_or(name)
}

/// Where a function's code ends: some compilers put a word of nothing after it, and then what a
/// debugger needs to know of it, its name among that.
fn end_of(code: &[u8]) -> u32 {
    let words: Vec<u32> = code.as_chunks::<4>().0.iter().map(|w| ORDER.get(w, 0, 4).unwrap_or(0) as u32).collect();
    // After an unconditional jump, to the link register or anywhere.
    let leaves = |w: u32| w == 0x4e80_0020 || w >> 26 == 18 && w & 1 == 0;
    let end = words.windows(2).position(|w| leaves(w[0]) && w[1] == 0);
    end.map_or(code.len(), |k| 4 * (k + 1)) as u32
}

pub fn read(b: &[u8]) -> Result<Laid, String> {
    let get = |at: usize, n: u8| ORDER.get(b, at, n).map(|v| v as u32).ok_or("cut short");
    let (sections, symbols, count) = (get(2, 2)?, get(8, 4)? as usize, get(12, 4)? as usize);
    let headers = 20 + get(16, 2)? as usize;
    // Where each section's bytes are in the file, and where it says it is.
    let mut held: Vec<(u32, u32, usize)> = Vec::new();
    let mut relocations = Vec::new();
    for k in 0..sections as usize {
        let h = headers + 40 * k;
        let (at, size, from, list) = (get(h + 12, 4)?, get(h + 16, 4)?, get(h + 20, 4)? as usize, get(h + 24, 4)? as usize);
        if from > 0 {
            held.push((at, size, from));
        }
        for r in 0..get(h + 32, 2)? as usize {
            let r = list + 10 * r;
            relocations.push(Relocation { at: get(r, 4)?, symbol: get(r + 4, 4)? as usize, kind: get(r + 9, 1)? as u8 });
        }
    }
    let texts = symbols + 18 * count;
    let text = |at: usize, most: usize| -> String { b.get(at..).unwrap_or(&[]).iter().take(most).take_while(|c| **c != 0).map(|c| *c as char).collect() };
    let mut pieces: BTreeMap<usize, Piece> = BTreeMap::new();
    // Names of places in a piece, which GCC has one of for all code: the piece, the place, whether
    // it's the file's own.
    let mut inside: BTreeMap<usize, (usize, u32, String, bool)> = BTreeMap::new();
    let mut k = 0;
    while k < count {
        let s = symbols + 18 * k;
        let (class, more) = (get(s + 16, 1)?, get(s + 17, 1)? as usize);
        if matches!(class, 2 | 107 | 111) && more > 0 {
            let a = s + 18 * more;
            let kind = get(a + 10, 1)?;
            let name = if get(s, 4)? == 0 { text(texts + get(s + 4, 4)? as usize, 4096) } else { text(s, 8) };
            if kind & 7 == 2 {
                inside.insert(k, (get(a, 4)? as usize, get(s + 8, 4)?, name, class == 107));
            } else {
                pieces.insert(
                    k,
                    Piece {
                        name,
                        at: get(s + 8, 4)?,
                        size: get(a, 4)?,
                        align: 1 << (kind >> 3).min(12),
                        kind: get(a + 11, 1)? as u8,
                        room: kind & 7 == 3,
                        outside: kind & 7 == 0,
                        local: class == 107,
                    },
                );
            }
        }
        k += 1 + more;
    }
    let mut l = Laid { processor: "powerpc", convention: Some("ppc-mac"), ..Laid::default() };
    l.image.big = true;
    // A descriptor stands for the function it has the address of.
    let first = |p: &Piece| relocations.iter().find(|r| r.at == p.at && r.kind == 0);
    let described: BTreeMap<usize, usize> =
        pieces.iter().filter(|(_, p)| p.kind == DESCRIBES && !p.outside).filter_map(|(k, p)| Some((*k, first(p)?.symbol))).collect();
    let rank = |p: &Piece| match p.kind {
        CODE | GLUE => 0,
        FIXED => 1,
        _ if p.room || p.kind == BARE => 5,
        _ => 2,
    };
    let mut list: Vec<usize> =
        pieces.iter().filter(|(k, p)| !p.outside && p.size > 0 && !matches!(p.kind, ENTRY | ANCHOR) && !described.contains_key(k)).map(|p| *p.0).collect();
    list.sort_by_key(|k| (rank(&pieces[k]), pieces[k].at, *k));
    let (mut at, mut last) = (laid::BASE, 0);
    let mut placed: BTreeMap<usize, u32> = BTreeMap::new();
    for k in &list {
        let p = &pieces[k];
        if rank(p) != last {
            last = rank(p);
            at = at.next_multiple_of(0x1000);
        }
        at = at.next_multiple_of(p.align.max(4));
        let from = held.iter().find(|s| p.at >= s.0 && p.at + p.size <= s.0 + s.1).map(|s| s.2 + (p.at - s.0) as usize);
        let data = if p.room { None } else { Some(from.and_then(|f| b.get(f..f + p.size as usize)).ok_or("a piece outside its section")?) }.unwrap_or(&[]);
        let offset = l.image.data.len() as u32;
        let code = rank(p) == 0;
        l.image.sections.push(Section { name: p.name.clone(), va: at, size: p.size, offset, raw: data.len() as u32, code, writable: rank(p) >= 2 });
        l.image.data.extend(data);
        placed.insert(*k, at);
        let named: Vec<_> = inside.values().filter(|n| n.0 == *k && n.1 >= p.at).collect();
        if code && !named.is_empty() {
            for (_, place, name, local) in named.iter().copied() {
                let next = named.iter().map(|n| n.1).filter(|n| n > place).min().unwrap_or(p.at + p.size);
                let own = data.get((place - p.at) as usize..(next - p.at) as usize).unwrap_or(&[]);
                l.functions.push(Named { at: at + (place - p.at), size: end_of(own), name: plain(name).into(), local: *local, shared: false });
            }
        } else if code {
            l.functions.push(Named { at, size: end_of(data), name: plain(&p.name).into(), local: p.local, shared: false });
        } else {
            l.data.insert(at, p.name.clone());
        }
        at = at.checked_add(p.size).ok_or("too big")?;
    }
    let outside = at.next_multiple_of(0x1000);
    at = outside;
    let mut named: BTreeMap<&str, u32> = BTreeMap::new();
    for (k, p) in pieces.iter().filter(|(_, p)| p.outside) {
        // A function and its descriptor are one.
        let a = *named.entry(plain(&p.name)).or_insert_with(|| {
            at += 16;
            at - 16
        });
        placed.insert(*k, a);
        l.missing.insert(a, plain(&p.name).into());
    }
    if at > outside {
        l.image.sections.push(Section { name: "outside".into(), va: outside, size: at - outside, offset: 0, raw: 0, code: false, writable: true });
    }
    let table = at.next_multiple_of(0x1000);
    l.gp = table + MIDDLE;
    let word = |a: u32| held.iter().find(|s| a >= s.0 && a + 4 <= s.0 + s.1).and_then(|s| get(s.2 + (a - s.0) as usize, 4).ok());
    // Where a symbol is here, where the file has it, and what it's called.
    let find = |k: usize| -> Option<(u32, u32, String)> {
        let k = described.get(&k).copied().unwrap_or(k);
        if let Some((home, place, name, _)) = inside.get(&k) {
            let p = pieces.get(home)?;
            return Some((placed.get(home)?.wrapping_add(place.wrapping_sub(p.at)), *place, plain(name).into()));
        }
        let p = pieces.get(&k)?;
        Some((*placed.get(&k)?, if p.outside { 0 } else { p.at }, plain(&p.name).into()))
    };
    for r in &relocations {
        let Some((home, piece)) = pieces.iter().find(|(k, p)| placed.contains_key(k) && !p.outside && p.at <= r.at && r.at < p.at + p.size) else { continue };
        let here = placed[home] + r.at - piece.at;
        let (form, held, slot, (symbol, own, name)) = match r.kind {
            0 => match (elf("powerpc", 1), word(r.at), find(r.symbol)) {
                (Some((f, _)), Some(w), Some(t)) => (f, w, false, t),
                _ => continue,
            },
            0x0a | 0x1a => match (elf("powerpc", 10), word(r.at), find(r.symbol)) {
                // The distance, in the middle of the instruction.
                (Some((f, _)), Some(w), Some(t)) => (f, (((w & 0x03ff_fffc) << 6) as i32 >> 6).wrapping_add(r.at as i32) as u32, false, t),
                _ => continue,
            },
            3 | 0x12 => {
                let Some(e) = pieces.get(&r.symbol) else { continue };
                if e.kind == ENTRY_DATA {
                    let Some(t) = find(r.symbol) else { continue };
                    (Form::Small(2), t.1, false, t)
                } else {
                    // What the entry of the table holds.
                    let Some((w, t)) = first(e).and_then(|x| Some((word(e.at)?, find(x.symbol)?))) else { continue };
                    let far = w.wrapping_sub(t.1);
                    (Form::Small(2), 0, true, (t.0.wrapping_add(if described.contains_key(&first(e).map_or(0, |x| x.symbol)) { 0 } else { far }), 0, t.2))
                }
            }
            k => {
                *l.unknown.entry(u32::from(k)).or_default() += 1;
                continue;
            }
        };
        let add = if slot { 0 } else { i64::from(held.wrapping_sub(own) as i32) };
        l.fixes.insert(here, Fix { at: here, form, kind: u32::from(r.kind), name: Some(name), symbol, add, slot });
    }
    l.functions.sort_by_key(|f| (f.at, f.local));
    l.functions.dedup_by_key(|f| f.at);
    laid::fill(&mut l, ORDER, table)?;
    Ok(l)
}

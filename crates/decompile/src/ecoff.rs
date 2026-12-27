//! The object files of MIPS systems before they had ELF (IRIX 4 and older, Ultrix), as their
//! published headers describe them: put into ELF's form, which the rest reads.

use crate::field::Order;
use std::collections::BTreeMap;

/// More than any object has.
const MOST: usize = 1 << 20;

/// Whether a file's own tables, and what's in its sections, have the upper byte first, and the
/// instructions it's for, when it's one. A compiler for the other order leaves the tables in its own.
fn kind(b: &[u8]) -> Option<(bool, bool, u32)> {
    [true, false].into_iter().find_map(|tables| {
        let magic = Order { big: tables }.get(b, 0, 2)?;
        let isa = |known: [u64; 3]| known.iter().position(|k| *k == magic).map(|n| (n as u32) << 28);
        isa([0x160, 0x163, 0x140]).map(|f| (tables, true, f)).or_else(|| isa([0x162, 0x166, 0x142]).map(|f| (tables, false, f)))
    })
}

pub fn is(b: &[u8]) -> bool {
    let sound = |(big, ..): (bool, bool, u32)| {
        let get = |at: usize, n: u8| Order { big }.get(b, at, n);
        let table = get(8, 4)? as usize;
        // The table of symbols has a number of its own.
        (get(16, 2)? == 56 && get(table, 2)? == 0x7009).then_some(())
    };
    kind(b).and_then(sound).is_some()
}

struct Section {
    name: String,
    start: u32,
    size: u32,
    data: Option<Vec<u8>>,
    /// Each place a linker fills in: where, ELF's number for how, and the symbol.
    fixes: Vec<(u32, u32, u32)>,
}

struct Symbol {
    name: String,
    value: u32,
    section: u16,
    /// ELF's kind of symbol, and whether other files see it.
    kind: u8,
    global: bool,
}

struct File<'a> {
    b: &'a [u8],
    order: Order,
}

impl File<'_> {
    fn number(&self, at: usize, n: u8) -> Result<u32, String> {
        self.order.get(self.b, at, n).map(|v| v as u32).ok_or_else(|| "cut short".into())
    }

    fn text(&self, at: usize, most: usize) -> String {
        let b = self.b.get(at..).unwrap_or_default();
        b.iter().take(most).take_while(|c| **c != 0).map(|c| *c as char).collect()
    }

    /// A symbol at `at`: where its name is among the names, its value, its kind and where it's kept.
    fn symbol(&self, at: usize) -> Result<(usize, u32, u8, u8), String> {
        let bits = self.b.get(at + 8..at + 10).ok_or("cut short")?;
        let (kind, class) =
            if self.order.big { (bits[0] >> 2, (bits[0] & 3) << 3 | bits[1] >> 5) } else { (bits[0] & 0x3f, bits[0] >> 6 | (bits[1] & 7) << 2) };
        Ok((self.number(at, 4)? as usize, self.number(at + 4, 4)?, kind, class))
    }
}

fn put(b: &mut [u8], at: usize, v: u32, n: usize, big: bool) {
    let all = if big { v.to_be_bytes() } else { v.to_le_bytes() };
    let part = if big { &all[4 - n..] } else { &all[..n] };
    if let Some(to) = b.get_mut(at..at + n) {
        to.copy_from_slice(part);
    }
}

/// The section a kind of place is, by the names they have.
fn kept_in(class: u8) -> Option<&'static str> {
    Some(match class {
        1 => ".text",
        2 => ".data",
        3 => ".bss",
        13 => ".sdata",
        14 => ".sbss",
        15 => ".rdata",
        22 => ".init",
        _ => return None,
    })
}

/// The same object as ELF has it.
pub fn as_elf(b: &[u8]) -> Result<Vec<u8>, String> {
    let (tables_big, big, isa) = kind(b).ok_or("not such an object")?;
    let f = File { b, order: Order { big: tables_big } };
    let data_order = Order { big };
    let gp = f.number(20 + 52, 4)?;
    let mut sections = Vec::new();
    let mut tables = Vec::new();
    for k in 0..f.number(2, 2)? as usize {
        let at = 20 + 56 + 40 * k;
        let (size, data) = (f.number(at + 16, 4)?, f.number(at + 20, 4)? as usize);
        let name = f.text(at, 8);
        let given =
            if name.ends_with("bss") || data == 0 { None } else { Some(b.get(data..data + size as usize).ok_or("a section that is cut short")?.to_vec()) };
        sections.push(Section { name, start: f.number(at + 12, 4)?, size, data: given, fixes: Vec::new() });
        tables.push((f.number(at + 24, 4)? as usize, f.number(at + 32, 2)? as usize));
    }
    let place = |name: &str| sections.iter().position(|s| s.name == name);
    // A symbol for each section first, then the file's own, then those others see.
    let mut symbols: Vec<Symbol> =
        (0..sections.len()).map(|k| Symbol { name: String::new(), value: 0, section: k as u16 + 1, kind: 3, global: false }).collect();
    let table = f.number(8, 4)? as usize;
    let part = |k: usize| Ok::<_, String>((f.number(table + 4 * k, 4)? as usize).min(MOST));
    // Where a value counts from the start of its section.
    let inside = |class: u8, value: u32| kept_in(class).and_then(place).map(|k| (k as u16 + 1, value.wrapping_sub(sections[k].start)));
    for k in 0..part(18)? {
        let file = part(19)? + 72 * k;
        let (names, first, count) = (f.number(file + 8, 4)? as usize, f.number(file + 16, 4)? as usize, f.number(file + 20, 4)? as usize);
        for n in 0..count.min(MOST) {
            let (name, value, kind, class) = f.symbol(part(9)? + 12 * (first + n))?;
            // A function only this file calls.
            if let (14, Some((section, value))) = (kind, inside(class, value)) {
                symbols.push(Symbol { name: f.text(part(15)? + names + name, 256), value, section, kind: 2, global: false });
            }
        }
    }
    let first = symbols.len();
    for k in 0..part(22)? {
        let (name, value, kind, class) = f.symbol(part(23)? + 16 * k + 4)?;
        let (section, value) = match (class, inside(class, value)) {
            (_, Some(p)) => p,
            (5, None) => (0xfff1, value),
            // Room for one any file may give: ELF has its alignment there.
            (17 | 18, None) => (0xfff2, if value >= 8 { 8 } else { 4 }),
            _ => (0, 0),
        };
        symbols.push(Symbol { name: f.text(part(17)? + name, 256), value, section, kind: if kind == 6 { 2 } else { 0 }, global: true });
    }
    const NAMES: [&str; 10] = ["", ".text", ".rdata", ".data", ".sdata", ".sbss", ".bss", ".init", ".lit8", ".lit4"];
    for (k, (from, count)) in tables.iter().enumerate() {
        let mut list = Vec::new();
        for n in 0..*count {
            let (at, w) = (f.number(from + 8 * n, 4)?, f.number(from + 8 * n + 4, 4)?);
            let (index, kind, outside) = if tables_big { (w >> 8, w >> 1 & 15, w & 1 == 1) } else { (w & 0x00ff_ffff, w >> 27 & 15, w >> 31 == 1) };
            list.push((at.wrapping_sub(sections[k].start), index, kind, outside));
        }
        let mut data = sections[k].data.clone().unwrap_or_default();
        let old = data.clone();
        let word = |at: u32| data_order.get(&old, at as usize, 4).map(|v| v as u32).ok_or("a place outside its section");
        let mut fixes = Vec::new();
        for (n, (at, index, kind, outside)) in list.iter().enumerate() {
            let (to, start) = if *outside {
                (first + *index as usize, 0)
            } else {
                let s = NAMES.get(*index as usize).and_then(|n| sections.iter().position(|s| s.name == *n)).ok_or("a place in no section")?;
                (s, sections[s].start)
            };
            let w = word(*at)?;
            let low = |w: u32| w as u16 as i16 as u32;
            let form = match kind {
                0 => continue,
                2 => {
                    put(&mut data, *at as usize, w.wrapping_sub(start), 4, big);
                    2
                }
                3 => {
                    let to = (w & 0x03ff_ffff).wrapping_sub(start >> 2) & 0x03ff_ffff;
                    put(&mut data, *at as usize, w & 0xfc00_0000 | to, 4, big);
                    4
                }
                4 => {
                    // Its other half is the next of the lower ones.
                    let half = list[n..].iter().find(|x| x.2 == 5).map_or(Ok(0), |x| word(x.0))?;
                    let whole = (w << 16).wrapping_add(low(half)).wrapping_sub(start);
                    put(&mut data, *at as usize, w & 0xffff_0000 | whole.wrapping_add(0x8000) >> 16, 4, big);
                    5
                }
                5 => {
                    put(&mut data, *at as usize, w & 0xffff_0000 | low(w).wrapping_sub(start) & 0xffff, 4, big);
                    6
                }
                6 | 7 => {
                    let past = if *outside { low(w) } else { low(w).wrapping_add(gp).wrapping_sub(start) };
                    put(&mut data, *at as usize, w & 0xffff_0000 | past & 0xffff, 4, big);
                    7
                }
                k => return Err(format!("a relocation of kind {k}")),
            };
            fixes.push((*at, form, to as u32 + 1));
        }
        if sections[k].data.is_some() {
            sections[k].data = Some(data);
        }
        sections[k].fixes = fixes;
    }
    Ok(written(&sections, &symbols, first, big, isa | 0x1000))
}

/// An ELF object of these.
fn written(sections: &[Section], symbols: &[Symbol], first: usize, big: bool, flags: u32) -> Vec<u8> {
    let half = |v: u32| if big { (v as u16).to_be_bytes() } else { (v as u16).to_le_bytes() };
    let word = |v: u32| if big { v.to_be_bytes() } else { v.to_le_bytes() };
    let words = |l: &[u32]| l.iter().flat_map(|v| word(*v)).collect::<Vec<u8>>();
    let (mut names, mut known) = (vec![0u8], BTreeMap::from([(String::new(), 0u32)]));
    let mut name = |n: &str| {
        *known.entry(n.to_string()).or_insert_with(|| {
            let at = names.len() as u32;
            names.extend(n.bytes().chain([0]));
            at
        })
    };
    let mut table = vec![0u8; 16];
    for s in symbols {
        table.extend(words(&[name(&s.name), s.value, 0]));
        table.extend([u8::from(s.global) << 4 | s.kind, 0]);
        table.extend(half(u32::from(s.section)));
    }
    let count = sections.len() as u32;
    let mut out = vec![0x7f, b'E', b'L', b'F', 1, if big { 2 } else { 1 }, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    out.extend(half(1));
    out.extend(half(8));
    out.extend(words(&[1, 0, 0]));
    let place = out.len();
    out.extend(words(&[0, flags]));
    for v in [52, 0, 0, 40, 2 * count + 3, 2 * count + 2] {
        out.extend(half(v));
    }
    let mut heads = vec![0u8; 40];
    let mut add = |out: &mut Vec<u8>, head: [u32; 8], data: Option<&[u8]>| {
        out.resize(out.len().next_multiple_of(16), 0);
        let [name, kind, flags, size, link, info, align, each] = head;
        heads.extend(words(&[name, kind, flags, 0, out.len() as u32, size, link, info, align, each]));
        out.extend(data.unwrap_or_default());
    };
    for s in sections {
        let flags = match s.name.as_str() {
            ".text" | ".init" => 6,
            ".rdata" => 2,
            n if n.starts_with(".s") || n.starts_with(".lit") => 0x1000_0003,
            _ => 3,
        };
        let kind = if s.data.is_some() { 1 } else { 8 };
        add(&mut out, [name(&s.name), kind, flags, s.size, 0, 0, 16, 0], s.data.as_deref());
    }
    for (k, s) in sections.iter().enumerate() {
        let data: Vec<u8> = s.fixes.iter().flat_map(|(at, form, to)| words(&[*at, to << 8 | form])).collect();
        add(&mut out, [name(&format!(".rel{}", s.name)), 9, 0, data.len() as u32, 2 * count + 1, k as u32 + 1, 4, 8], Some(&data));
    }
    add(&mut out, [name(".symtab"), 2, 0, table.len() as u32, 2 * count + 2, first as u32 + 1, 4, 16], Some(&table));
    let own = name(".strtab");
    add(&mut out, [own, 3, 0, names.len() as u32, 0, 0, 1, 0], Some(&names));
    out.resize(out.len().next_multiple_of(16), 0);
    let at = word(out.len() as u32);
    out[place..place + 4].copy_from_slice(&at);
    out.extend(heads);
    out
}

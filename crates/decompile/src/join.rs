//! The original with its functions replaced by what a compiler made of a source: each function's
//! object goes in a new part of the program, and the original's function starts with a jump there.
//! So everything written runs, whether it came out the same or not, and what it does can be compared.

use crate::image::{text_at, u16_at, u32_at};
use crate::score::address_in;
use crate::shape::{Gives, Proto};
use crate::split::Split;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Range;

use iced_x86::Register;

/// A program with functions of ours in it.
#[derive(Debug, Default)]
pub struct Joined {
    pub program: Vec<u8>,
    /// Each function of ours, by the original's: where it starts, and where its object is.
    pub places: BTreeMap<u32, (u32, Range<u32>)>,
    /// Where functions whose arguments go in registers of their compiler's choosing are called with
    /// all of them on the stack, and which each is.
    pub doors: BTreeMap<u32, u32>,
    /// Why others are still the original's.
    pub left: BTreeMap<u32, String>,
}

const DISCARDED: u32 = 0x0200_0000;
const REMOVED: u32 = 0x0800;
const EMPTY: u32 = 0x80;
/// Read, written and run, with code in it.
const ALL: u32 = 0xe000_0020;
/// An address, the same from the program's start, and one from the end of its own place.
const ADDRESS: u16 = 6;
const OFFSET: u16 = 7;
const RELATIVE: u16 = 0x14;
/// `jmp` and how far.
const JUMP: usize = 5;

pub(crate) struct Part<'a> {
    pub bytes: &'a [u8],
    pub size: u32,
    align: u32,
    pub code: bool,
    /// Where each place the linker fills in is, its symbol and its kind.
    pub places: Vec<(u32, u32, u16)>,
}

pub(crate) struct Symbol {
    pub name: String,
    pub value: u32,
    pub section: i16,
    /// Whether it's for all to see, or its own file's.
    pub class: u8,
}

fn number(r: Register) -> u8 {
    r.number() as u8
}

/// `push [esp + n]` as often as there are words: each push brings the next one there.
fn again(b: &mut Vec<u8>, words: u32, before: u32) {
    for _ in 0..words {
        b.extend([0xff, 0x74, 0x24, (4 * (before + words)) as u8]);
    }
}

/// A call from `at`, where the code so far ends up.
fn call(b: &mut Vec<u8>, at: u32, to: u32) {
    let from = at + b.len() as u32 + 5;
    b.push(0xe8);
    b.extend(to.wrapping_sub(from).to_le_bytes());
}

fn back(b: &mut Vec<u8>, pops: u32) {
    if pops == 0 {
        b.push(0xc3);
    } else {
        b.push(0xc2);
        b.extend((pops as u16).to_le_bytes());
    }
}

/// Code at `at` that calls a function with its arguments in the registers it wants, having got all of
/// them on the stack; `pops` when it takes them off.
fn to_registers(p: &Proto, at: u32, to: u32, pops: bool) -> Vec<u8> {
    let kept = [Register::EBX, Register::ESI, Register::EDI, Register::EBP];
    let registers = p.chosen_registers();
    let mut b: Vec<u8> = kept.iter().map(|r| 0x50 + number(*r)).collect();
    let (saved, k) = (kept.len() as u32, registers.len() as u32);
    again(&mut b, p.stack, saved + k);
    for (j, r) in registers.iter().enumerate() {
        b.extend([0x8b, 0x44 | number(*r) << 3, 0x24, (4 * (p.stack + saved + 1 + j as u32)) as u8]);
    }
    call(&mut b, at, to);
    if p.pops == 0 && p.stack > 0 {
        b.extend([0x83, 0xc4, (4 * p.stack) as u8]);
    }
    b.extend(kept.iter().rev().map(|r| 0x58 + number(*r)));
    back(&mut b, if pops { 4 * (p.stack + k) } else { 0 });
    b
}

/// Code at `at` that calls a function with all its arguments on the stack, having got some in
/// registers. Those that call it may know which others it leaves alone.
fn to_stack(p: &Proto, at: u32, to: u32, pops: bool) -> Vec<u8> {
    let mut kept = vec![Register::ECX];
    kept.extend((p.gives != Gives::Long).then_some(Register::EDX));
    kept.extend((p.gives == Gives::Nothing).then_some(Register::EAX));
    let registers = p.chosen_registers();
    let mut b: Vec<u8> = kept.iter().map(|r| 0x50 + number(*r)).collect();
    again(&mut b, p.stack, kept.len() as u32);
    b.extend(registers.iter().rev().map(|r| 0x50 + number(*r)));
    call(&mut b, at, to);
    if !pops {
        b.extend([0x83, 0xc4, (4 * (p.stack + registers.len() as u32)) as u8]);
    }
    b.extend(kept.iter().rev().map(|r| 0x58 + number(*r)));
    back(&mut b, p.pops);
    b
}

/// One object file, as it's put in the program.
pub(crate) struct Whole<'a> {
    pub parts: BTreeMap<i16, Part<'a>>,
    pub symbols: HashMap<u32, Symbol>,
}

impl<'a> Whole<'a> {
    pub fn read(b: &'a [u8]) -> Option<Self> {
        let (n, symptr, nsym) = (u16_at(b, 2)?, u32_at(b, 8)? as usize, u32_at(b, 12)?);
        let strings = symptr + 18 * nsym as usize;
        let name = |o: usize| -> Option<String> {
            if u32_at(b, o)? == 0 { Some(text_at(b, strings + u32_at(b, o + 4)? as usize)) } else { Some(text_at(b.get(o..o + 8)?, 0)) }
        };
        let mut parts = BTreeMap::new();
        for i in 0..n as usize {
            let o = 20 + 40 * i;
            let flags = u32_at(b, o + 36)?;
            if flags & (DISCARDED | REMOVED) != 0 {
                continue;
            }
            let (size, raw, rel) = (u32_at(b, o + 16)?, u32_at(b, o + 20)? as usize, u32_at(b, o + 24)? as usize);
            let bytes = if flags & EMPTY != 0 || raw == 0 { &[][..] } else { b.get(raw..raw + size as usize)? };
            let places = (0..usize::from(u16_at(b, o + 32)?))
                .map(|k| Some((u32_at(b, rel + 10 * k)?, u32_at(b, rel + 10 * k + 4)?, u16_at(b, rel + 10 * k + 8)?)))
                .collect::<Option<Vec<_>>>()?;
            let align = 1 << ((flags >> 20 & 15).max(1) - 1);
            parts.insert(i as i16 + 1, Part { bytes, size, align, code: flags & 0x20 != 0, places });
        }
        let (mut symbols, mut i) = (HashMap::new(), 0u32);
        while i < nsym {
            let o = symptr + 18 * i as usize;
            symbols.insert(i, Symbol { name: name(o)?, value: u32_at(b, o + 8)?, section: u16_at(b, o + 12)? as i16, class: *b.get(o + 16)? });
            i += 1 + u32::from(*b.get(o + 17)?);
        }
        Some(Self { parts, symbols })
    }
}

/// The program's own names, turned round.
pub(crate) struct Names {
    known: HashMap<String, u32>,
    /// By function, where it's called with all its arguments on the stack.
    doors: BTreeMap<u32, u32>,
    /// A function that does nothing.
    nothing: Option<u32>,
}

impl Names {
    pub fn of(s: &Split) -> Self {
        let mut known = HashMap::new();
        for (at, i) in &s.program.image.imports {
            known.insert(format!("__imp_{}", i.name), *at);
            known.insert(format!("__imp__{}", i.name), *at);
        }
        for (at, n) in &s.program.names {
            known.entry(n.clone()).or_insert(*at);
            known.entry(format!("_{n}")).or_insert(*at);
        }
        for (at, n) in crate::whole::library_names(&s.program, &s.libraries.known) {
            known.entry(n).or_insert(at);
        }
        Self { known, doors: BTreeMap::new(), nothing: None }
    }

    /// Where a name is, by what's known of the function that uses it first.
    pub fn find(&self, name: &str, own: &HashMap<String, u32>) -> Option<u32> {
        if name == "__except_list" {
            return Some(0);
        }
        // Says only that fractions are used.
        if name == "__fltused" {
            return Some(0x9875);
        }
        let short = || {
            let (plain, takes) = name.rsplit_once('@')?;
            takes.bytes().all(|c| c.is_ascii_digit()).then(|| self.known.get(plain).copied())?
        };
        // A callee put in front of its caller has the names it uses made its own: `_of_free_00401000` is `_free`.
        let theirs = || {
            let (before, rest) = name.split_once(crate::seen::OF)?;
            let cut = rest.match_indices('_').map(|m| m.0).find(|k| rest.get(k + 1..k + 9).is_some_and(|h| h.bytes().all(|c| c.is_ascii_hexdigit())))?;
            let whole = format!("{before}{}{}", &rest[..cut], &rest[cut + 9..]);
            let bare = whole.rsplit_once('@').map_or(whole.as_str(), |w| w.0);
            own.get(&whole).or_else(|| self.known.get(&whole)).or_else(|| self.known.get(bare)).copied()
        };
        // One whose first argument is handed over in a register: `__imp_@Hose@4`.
        let quick = || {
            let (before, rest) = name.split_once('@')?;
            self.known.get(&format!("{before}{}", rest.rsplit_once('@')?.0)).copied()
        };
        let at = address_in(name).or_else(|| own.get(name).copied()).or_else(|| self.known.get(name).copied()).or_else(short).or_else(theirs).or_else(quick)?;
        Some(self.doors.get(&at).copied().unwrap_or(at))
    }
}

/// The original, `file`, with the functions that `objects` has replaced by those.
pub fn join(s: &Split, file: &[u8], objects: &[(u32, Vec<u8>)]) -> Option<Joined> {
    let mut out = file.to_vec();
    let pe = u32_at(file, 0x3c)? as usize;
    let (count, opt) = (u16_at(file, pe + 6)?, pe + 24);
    let table = opt + usize::from(u16_at(file, pe + 20)?);
    let (base, step, unit) = (u32_at(file, opt + 28)?, u32_at(file, opt + 32)?, u32_at(file, opt + 36)?);
    let header = table + 40 * usize::from(count);
    // There has to be room for one more section's record.
    if header + 40 > u32_at(file, opt + 60)? as usize || file.get(header..header + 40)?.iter().any(|b| *b != 0) {
        return None;
    }
    let end = s.program.image.sections.iter().map(|x| x.va + x.size.max(x.raw)).max()?;
    let start = end.next_multiple_of(step);
    let mut names = Names::of(s);
    let (mut new, mut left, mut jumps) = (Vec::new(), BTreeMap::new(), Vec::new());
    new.extend([0xc3, 0xcc, 0xcc, 0xcc]);
    names.nothing = Some(start);
    let own = |e: &u32| s.shapes.protos.get(e).filter(|p| p.chosen != 0 && s.program.functions.contains_key(e));
    for e in s.program.functions.keys() {
        if let Some(p) = own(e) {
            let at = start + new.len() as u32;
            new.extend(to_registers(p, at, *e, p.pops > 0));
            names.doors.insert(*e, at);
        }
    }
    for (entry, bytes) in objects {
        match put(s, &names, *entry, bytes, start + new.len() as u32) {
            Ok((more, to)) => {
                let from = start + new.len() as u32;
                new.extend(more);
                let object = from..start + new.len() as u32;
                let mut enter = to;
                if let Some(p) = own(entry) {
                    enter = object.end;
                    new.extend(to_stack(p, enter, to, p.pops > 0));
                }
                jumps.push((*entry, enter, to, object));
            }
            Err(why) => _ = left.insert(*entry, why),
        }
        while new.len() % 16 != 0 {
            new.push(0xcc);
        }
    }
    let at_file = |va: u32| s.program.image.sections.iter().find(|x| va >= x.va && va < x.va + x.raw).map(|x| (x.offset + va - x.va) as usize);
    let starts: BTreeSet<u32> = s.program.functions.keys().copied().collect();
    let mut places = BTreeMap::new();
    for (entry, enter, to, object) in jumps {
        let room = starts.range(entry + 1..).next().map_or(JUMP as u32, |n| n - entry);
        match at_file(entry).filter(|_| room >= JUMP as u32) {
            Some(o) => {
                places.insert(entry, (to, object));
                out[o] = 0xe9;
                out[o + 1..o + JUMP].copy_from_slice(&enter.wrapping_sub(entry + JUMP as u32).to_le_bytes());
            }
            None => _ = left.insert(entry, "no room for a jump".into()),
        }
    }
    while !out.len().is_multiple_of(unit as usize) {
        out.push(0);
    }
    let raw = out.len() as u32;
    let size = new.len() as u32;
    new.resize(new.len().next_multiple_of(unit as usize), 0);
    let mut set = |o: usize, v: u32| out[o..o + 4].copy_from_slice(&v.to_le_bytes());
    set(opt + 56, (start - base + size).next_multiple_of(step));
    // Nothing checks this for a program, and the original's is wrong now.
    set(opt + 64, 0);
    set(header + 8, size);
    set(header + 12, start - base);
    set(header + 16, new.len() as u32);
    set(header + 20, raw);
    set(header + 36, ALL);
    out[header..header + 8].copy_from_slice(b".ours\0\0\0");
    out[pe + 6..pe + 8].copy_from_slice(&(count + 1).to_le_bytes());
    out.extend(new);
    let doors = names.doors.iter().map(|(e, d)| (*d, *e)).collect();
    Some(Joined { program: out, places, doors, left })
}

/// One object at an address: its bytes there, and where its function is.
fn put(s: &Split, names: &Names, entry: u32, bytes: &[u8], at: u32) -> Result<(Vec<u8>, u32), String> {
    let o = Whole::read(bytes).ok_or("not an object")?;
    let read = crate::object::Object::read(bytes.to_vec()).ok_or("not an object")?;
    let own_name = read.functions().find(|n| address_in(n) == Some(entry)).or_else(|| read.functions().next()).ok_or("no function")?.to_string();
    let own: HashMap<String, u32> = s.names_used(entry, &read);
    let tables = s.compiled(entry, &read).map(|c| s.tables_in_order(entry, &c)).unwrap_or_default();
    let mut out: Vec<u8> = Vec::new();
    let mut where_: BTreeMap<i16, u32> = BTreeMap::new();
    for (k, p) in &o.parts {
        while !(at as usize + out.len()).is_multiple_of(p.align.max(4) as usize) {
            out.push(0xcc);
        }
        where_.insert(*k, at + out.len() as u32);
        out.extend_from_slice(p.bytes);
        out.resize(out.len() + p.size as usize - p.bytes.len(), 0);
    }
    let place = |y: &Symbol| -> Result<u32, String> {
        // The table of a class whose functions are elsewhere is the original's.
        if y.section > 0 && !y.name.starts_with("??_7") {
            return where_.get(&y.section).map(|w| w + y.value).ok_or_else(|| format!("{} is left out", y.name));
        }
        if y.name.starts_with("??_7") {
            return s.table_like(entry, &read.held(&y.name)).or_else(|| tables.get(&y.name).copied()).ok_or_else(|| format!("no table is like {}", y.name));
        }
        // An object that's handed over is ended by who gets it: what ends it is only named.
        let ends = || names.nothing.filter(|_| y.name.starts_with("??1"));
        names.find(&y.name, &own).or_else(ends).ok_or_else(|| format!("where {} is isn't known", y.name))
    };
    for (k, p) in &o.parts {
        let from = where_[k];
        // The original's own tables are used.
        if o.symbols.values().any(|y| y.section == *k && y.name.starts_with("??_7")) {
            continue;
        }
        for (off, sym, kind) in &p.places {
            let y = o.symbols.get(sym).ok_or("a reference to nothing")?;
            let i = (from - at + off) as usize;
            let add = u32_at(&out, i).ok_or("a place outside")?;
            let to = place(y)?.wrapping_add(add);
            let v = match *kind {
                ADDRESS => to,
                RELATIVE => to.wrapping_sub(from + off + 4),
                OFFSET => to.wrapping_sub(s.program.image.base),
                0 => continue,
                k => return Err(format!("a reference of kind {k:#x}")),
            };
            out[i..i + 4].copy_from_slice(&v.to_le_bytes());
        }
    }
    // One whose arguments are in registers is called by another, that has them all on the stack.
    let mut all = o.symbols.values().filter(|y| y.section > 0 && y.name != own_name);
    let calls = all.find(|y| y.name.contains("craft_calls_") && s.shapes.protos.get(&entry).is_some_and(|p| p.chosen != 0));
    let y = calls.or_else(|| o.symbols.values().find(|y| y.name == own_name && y.section > 0)).ok_or("no function")?;
    let to = where_.get(&y.section).ok_or("the function is left out")? + y.value;
    Ok((out, to))
}

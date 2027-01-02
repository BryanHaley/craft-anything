//! Linked programs and shared libraries, laid out as object files are ([`crate::laid`]): their
//! sections at addresses of 32 bits, what they ask of other files by name, and where their
//! functions are. Names a file still has for its own are used when they're wanted; without them,
//! functions are found by the tables for unwinding, by what's called, and by what lies between.

use crate::field::{Form, Order};
use crate::flow::Code;
use crate::front::Front;
use crate::image::{Image, Section};
use crate::laid::{Fix, Laid, Named, processor};
use crate::pcode::{Lifter, OpCode, Space, Varnode, evaluate};
use crate::program::Function;
use crate::starts::Finder;
use object::{BinaryFormat, Object as _, ObjectSection as _, ObjectSymbol as _, SectionKind, SymbolKind};
use std::collections::{BTreeMap, BTreeSet};

/// Where a file that can be put anywhere, or that is put higher than 32 bits reach, goes.
const BASE: u64 = 0x0040_0000;

/// What reading a linked file gives, before its functions are looked for.
#[derive(Debug, Clone, Default)]
pub struct Linked {
    pub laid: Laid,
    /// Addresses that functions are known to start at, and end at where that's known too.
    starts: BTreeMap<u32, u32>,
    /// Pieces of functions that are away from the rest.
    pieces: BTreeMap<u32, u32>,
    /// Whether it's a library other programs load.
    pub shared: bool,
}

/// Whether a file is linked, and not an object or an archive.
pub fn is_linked(bytes: &[u8]) -> bool {
    crate::brew::is(bytes) || object::File::parse(bytes).is_ok_and(|f| matches!(f.kind(), object::ObjectKind::Executable | object::ObjectKind::Dynamic))
}

/// Read a program or shared library; `named` to use the names it has of its own functions.
pub fn read(bytes: &[u8], named: bool) -> Result<Linked, String> {
    if let Some(m) = crate::brew::Module::read(bytes) {
        return Ok(Linked { laid: m.laid(), ..Linked::default() });
    }
    let f = object::File::parse(bytes).map_err(|e| e.to_string())?;
    let processor = processor(&f, bytes).ok_or_else(|| format!("a processor that isn't known: {:?}", f.architecture()))?;
    let order = Order { big: !f.is_little_endian() };
    let coff = f.format() == BinaryFormat::Pe;
    let low = f.sections().filter(|s| s.address() > 0).map(|s| s.address()).min().ok_or("no sections")?;
    let base = if coff { f.relative_address_base() } else { 0 };
    // What's added to every address.
    // A program for a machine of 32 bits may be anywhere in them.
    let most = if f.is_64() || coff { 0x7fff_ffff } else { 0xfff0_0000 };
    let shift = if !(0x1_0000..=most).contains(&low) { BASE.wrapping_sub(if coff { base } else { low & !0xffff }) } else { 0 };
    let here = |a: u64| a.wrapping_add(shift) as u32;
    let mut out = Linked { shared: f.kind() == object::ObjectKind::Dynamic && f.entry() == 0 || coff && is_dll(bytes), ..Linked::default() };
    let l = &mut out.laid;
    (l.processor, l.coff, l.image.big) = (processor, coff, order.big);
    l.image.base = here(low) & !0xffff;
    l.image.entry = if f.entry() == 0 { 0 } else { here(f.entry()) };
    for s in f.sections().filter(|s| s.address() > 0 && s.size() > 0) {
        let data = if s.kind() == SectionKind::UninitializedData { Vec::new() } else { s.uncompressed_data().map_err(|e| e.to_string())?.into_owned() };
        let writable =
            matches!(s.kind(), SectionKind::Data | SectionKind::UninitializedData | SectionKind::Common) && !s.name().unwrap_or("").contains("rel.ro");
        let size = u32::try_from(s.size()).map_err(|e| e.to_string())?;
        l.image.sections.push(Section {
            name: s.name().unwrap_or("").to_string(),
            va: here(s.address()),
            size,
            offset: l.image.data.len() as u32,
            raw: (data.len() as u32).min(size),
            code: s.kind() == SectionKind::Text,
            writable,
        });
        l.image.data.extend(data);
    }
    l.image.sections.sort_by_key(|s| s.va);
    if coff {
        windows(&f, bytes, shift, order, &mut out)?
    } else {
        elf(&f, shift, order, &mut out)
    }
    let mut bases: BTreeMap<&'static str, u32> = BTreeMap::new();
    for s in f.symbols().chain(f.dynamic_symbols()) {
        let name = s.name().unwrap_or("");
        let own = s.kind() == SymbolKind::Text && !s.is_undefined() && s.address() > 0;
        if own && (named || s.is_global() && f.dynamic_symbols().any(|d| d.address() == s.address())) {
            let mut at = here(s.address());
            if processor == "arm" {
                out.laid.thumb.insert(at & !1, at & 1 == 1);
                at &= !1;
            }
            let end = if s.size() > 0 { at + s.size() as u32 } else { 0 };
            out.starts.insert(at, end);
            out.laid.functions.push(Named { at, size: s.size() as u32, name: name.into(), local: !s.is_global(), shared: s.is_weak() });
        }
        let register = match name {
            "_gp" => "gp",
            "_SDA_BASE_" => "r13",
            "_SDA2_BASE_" => "r2",
            _ => continue,
        };
        if !s.is_undefined() {
            bases.insert(register, here(s.address()));
        }
    }
    // MIPS programs say it in a table of the registers they use.
    if let Some(gp) = f.section_by_name(".reginfo").and_then(|s| order.get(s.data().ok()?, 20, 4)).filter(|v| *v != 0) {
        bases.entry("gp").or_insert(here(gp));
    }
    out.laid.bases = Some(bases);
    if processor.starts_with("powerpc") {
        for (at, name) in keepers(&out.laid.image) {
            out.laid.missing.entry(at).or_insert(name);
            out.starts.remove(&at);
        }
    }
    if processor == "arm" && out.laid.thumb.is_empty() && is_thumb(&out.laid) {
        let all = out.laid.image.sections.iter().filter(|s| s.code).map(|s| (s.va, true)).collect();
        out.laid.thumb = all;
    }
    Ok(out)
}

fn is_dll(bytes: &[u8]) -> bool {
    let at = |o: usize, n: u8| Order { big: false }.get(bytes, o, n);
    at(0x3c, 4).and_then(|p| at(p as usize + 22, 2)).is_some_and(|c| c & 0x2000 != 0)
}

/// What an ELF file asks of others, its data that depends on where it is, and its unwind table.
fn elf(f: &object::File<'_>, shift: u64, order: Order, out: &mut Linked) {
    let wide = f.is_64();
    let n = if wide { 8 } else { 4 };
    let here = |a: u64| a.wrapping_add(shift) as u32;
    let l = &mut out.laid;
    let mut slots: BTreeMap<u32, String> = BTreeMap::new();
    // What such code asks of others gets a place past everything, as it has none here.
    let beyond = l.image.sections.iter().map(|s| s.va + s.size).max().unwrap_or(0).next_multiple_of(0x1000);
    let mut outside: BTreeMap<String, u32> = BTreeMap::new();
    for (at, r) in f.dynamic_relocations().into_iter().flatten() {
        let at = here(at);
        let symbol = match r.target() {
            object::RelocationTarget::Symbol(i) => f.dynamic_symbol_table().and_then(|t| object::ObjectSymbolTable::symbol_by_index(&t, i).ok()),
            _ => None,
        };
        let Some(o) = l.image.section(at).filter(|s| at + u32::from(n) <= s.va + s.raw).map(|s| (at - s.va + s.offset) as usize) else {
            if let Some(name) = symbol.as_ref().and_then(|s| s.name().ok()) {
                slots.insert(at, name.into());
            }
            continue;
        };
        // Code that can't go anywhere has its calls filled in when it's loaded, where they are.
        if l.image.is_code(at)
            && let (Some(s), object::RelocationFlags::Elf { r_type }) = (&symbol, r.flags())
            && let Some((form, false)) = crate::field::elf(l.processor, r_type)
        {
            let add = if r.has_implicit_addend() { form.held(order, &l.image.data, o).unwrap_or(0) } else { r.addend() };
            let to = if s.is_undefined() {
                let next = beyond + 16 * outside.len() as u32;
                *outside.entry(s.name().unwrap_or("").to_string()).or_insert(next)
            } else {
                here(s.address())
            };
            form.write(order, &mut l.image.data, o, at, to.wrapping_add(add as u32), l.gp);
            continue;
        }
        let held = order.get(&l.image.data, o, n).unwrap_or(0);
        let add = if r.has_implicit_addend() { held } else { r.addend() as u64 };
        let to = match symbol {
            Some(s) if s.is_undefined() => {
                slots.insert(at, s.name().unwrap_or("").into());
                continue;
            }
            Some(s) => s.address().wrapping_add(add),
            // Without a symbol it's the file's own place.
            None => add,
        };
        order.put(&mut l.image.data, o, n, u64::from(here(to)));
    }
    if !outside.is_empty() {
        let size = 16 * outside.len() as u32;
        l.image.sections.push(Section { name: "outside".into(), va: beyond, size, offset: 0, raw: 0, code: false, writable: true });
        l.missing.extend(outside.into_iter().map(|(name, a)| (a, name)));
    }
    // A stub that jumps by way of one of those slots is what's called.
    for s in l.image.sections.clone().iter().filter(|s| s.name.starts_with(".plt") || s.name == ".MIPS.stubs") {
        stubs(l, s, &slots);
    }
    for (a, name) in slots {
        l.missing.entry(a).or_insert(name);
    }
    if let Some(s) = l.image.sections.iter().find(|s| s.name == ".eh_frame").cloned() {
        let bytes = l.image.data.get(s.offset as usize..(s.offset + s.raw) as usize).unwrap_or(&[]).to_vec();
        out.starts.extend(frames(&bytes, s.va, order, wide));
    }
}

/// x86's stubs: `jmp` by way of a slot, an address or a distance away.
fn stubs(l: &mut Laid, s: &Section, slots: &BTreeMap<u32, String>) {
    let bytes = l.image.data.get(s.offset as usize..(s.offset + s.raw) as usize).unwrap_or(&[]).to_vec();
    let little = Order { big: false };
    let got = l.image.sections.iter().find(|s| s.name == ".got.plt").or_else(|| l.image.sections.iter().find(|s| s.name == ".got")).map_or(0, |s| s.va);
    for k in (0..bytes.len().saturating_sub(5)).step_by(if s.name == ".plt.got" { 8 } else { 16 }) {
        let entry = &bytes[k..bytes.len().min(k + 16)];
        let Some(j) = (0..entry.len().saturating_sub(5)).find(|j| entry[*j] == 0xff && matches!(entry[j + 1], 0x25 | 0xa3)) else { continue };
        let d = little.get(entry, j + 2, 4).unwrap_or(0) as u32;
        let to = match (entry[j + 1], l.processor) {
            (0x25, "x64") => s.va.wrapping_add((k + j + 6) as u32).wrapping_add(d),
            (0x25, _) => d,
            _ => got.wrapping_add(d),
        };
        if let Some(n) = slots.get(&to) {
            l.missing.insert(s.va + k as u32, n.clone());
        }
    }
}

/// Functions by the entries of `.eh_frame`: where each starts and ends.
fn frames(b: &[u8], va: u32, order: Order, wide: bool) -> BTreeMap<u32, u32> {
    let mut out = BTreeMap::new();
    let mut encodings: BTreeMap<usize, u8> = BTreeMap::new();
    let word = |o: usize| order.get(b, o, 4).map(|v| v as usize);
    let mut at = 0;
    while let Some(n) = word(at).filter(|n| *n > 0 && *n < 0xffff_fff0) {
        let (id_at, end) = (at + 4, at + 4 + n);
        let Some(id) = word(id_at) else { break };
        if id == 0 {
            // The letters say what's in it; `R` how addresses are written.
            let mut p = id_at + 5;
            let letters: Vec<u8> = b.get(p..).unwrap_or(&[]).iter().take_while(|c| **c != 0).copied().collect();
            p += letters.len() + 1;
            for _ in 0..2 {
                p += b.get(p..).unwrap_or(&[]).iter().take_while(|c| **c & 0x80 != 0).count() + 1;
            }
            p += 1;
            let mut encoding = 0;
            if letters.first() == Some(&b'z') {
                p += 1;
                for c in &letters[1..] {
                    match c {
                        b'R' => encoding = b.get(p).copied().unwrap_or(0),
                        b'P' => {
                            p += match b.get(p).copied().unwrap_or(0) & 7 {
                                0 => {
                                    if wide {
                                        8
                                    } else {
                                        4
                                    }
                                }
                                2 => 2,
                                3 => 4,
                                _ => 8,
                            }
                        }
                        _ => {}
                    }
                    p += 1;
                }
            }
            encodings.insert(at, encoding);
        } else if let Some(e) = id_at.checked_sub(id).and_then(|c| encodings.get(&c)) {
            let size: u8 = match e & 7 {
                0 => {
                    if wide {
                        8
                    } else {
                        4
                    }
                }
                2 => 2,
                3 => 4,
                _ => 8,
            };
            let first = id_at + 4;
            if let (Some(v), Some(len)) = (order.get(b, first, size), order.get(b, first + usize::from(size), size)) {
                // Only the low half matters, as everything is within 32 bits here.
                let v = v as u32;
                let start = if e & 0x70 == 0x10 { va.wrapping_add(first as u32).wrapping_add(v) } else { v };
                out.insert(start, start.wrapping_add(len as u32));
            }
        }
        at = end;
    }
    out
}

/// What a Windows file asks of others, its addresses, and x64's table of functions.
fn windows(f: &object::File<'_>, bytes: &[u8], shift: u64, order: Order, out: &mut Linked) -> Result<(), String> {
    let base = f.relative_address_base();
    let here = |a: u64| a.wrapping_add(shift) as u32;
    let l = &mut out.laid;
    if shift != 0 {
        relocate(l, base, shift, bytes, order, f.is_64());
    }
    if f.is_64() {
        l.gp = here(base);
        // What's said of how it's loaded has the place among its later parts.
        let said = table(bytes, order, true, 10).map(|t| here(base) + t.0);
        let has = |far: u32| said.filter(|a| l.image.u32(*a).is_some_and(|n| n >= far + 8)).and_then(|a| l.image.u32(a + far)).filter(|a| *a != 0);
        (l.image.cookie, l.image.guard) = (has(0x58), has(0x78));
    }
    for i in imports(l, here(base), bytes, order, f.is_64()) {
        l.missing.insert(i.0, i.1);
    }
    if f.is_64()
        && let Some(s) = l.image.sections.iter().find(|s| s.name == ".pdata").cloned()
    {
        let mut told = Vec::new();
        for k in 0..s.raw / 12 {
            let word = |o: u32| l.image.u32(s.va + 12 * k + o);
            let (Some(a), Some(z), Some(unwind)) = (word(0), word(4), word(8)) else { break };
            if a == 0 {
                break;
            }
            // One that goes on from another entry is a piece of that function.
            let chained = l.image.read(here(base) + unwind, 1).is_some_and(|b| b[0] >> 3 & 4 != 0);
            let (a, z) = (here(base) + a, here(base) + z);
            told.push((a, here(base) + unwind));
            // It's part of that one when it's right behind it.
            match out.starts.range_mut(..a).next_back().filter(|(_, end)| chained && **end == a) {
                Some((_, end)) => *end = z,
                None if chained => _ = out.pieces.insert(a, z),
                None => _ = out.starts.insert(a, z),
            }
        }
        l.cleanups = crate::cleanups::find(&l.image, here(base), &told);
    }
    for e in f.exports().unwrap_or_default() {
        let at = here(e.address());
        if out.laid.image.is_code(at) {
            out.starts.entry(at).or_insert(0);
            let name = String::from_utf8_lossy(e.name()).into_owned();
            // What others can call is the program's own, whatever it's called.
            out.laid.exports.insert(at, name);
        }
    }
    Ok(())
}

/// A field of a Windows file's header: the address and size of one of its tables.
fn table(bytes: &[u8], order: Order, wide: bool, k: usize) -> Option<(u32, u32)> {
    let pe = order.get(bytes, 0x3c, 4)? as usize;
    let at = pe + 24 + if wide { 112 } else { 96 } + 8 * k;
    Some((order.get(bytes, at, 4)? as u32, order.get(bytes, at + 4, 4)? as u32)).filter(|t| t.0 != 0)
}

/// Move the addresses in a Windows file's data as the system would.
fn relocate(l: &mut Laid, base: u64, shift: u64, bytes: &[u8], order: Order, wide: bool) {
    let here = base.wrapping_add(shift) as u32;
    let Some((at, size)) = table(bytes, order, wide, 5) else { return };
    let mut p = here + at;
    while p < here + at + size {
        let (Some(page), Some(n)) = (l.image.u32(p), l.image.u32(p + 4).filter(|n| *n >= 8)) else { break };
        for k in 0..(n - 8) / 2 {
            let Some(e) = l.image.read(p + 8 + 2 * k, 2).and_then(|b| order.get(b, 0, 2)) else { break };
            let n = match e >> 12 {
                3 => 4,
                10 => 8,
                _ => continue,
            };
            let place = here + page + (e as u32 & 0xfff);
            let Some(o) = l.image.section(place).map(|s| (place - s.va + s.offset) as usize) else { continue };
            if let Some(v) = order.get(&l.image.data, o, n) {
                order.put(&mut l.image.data, o, n, v.wrapping_add(shift));
                l.image.relocs.insert(place);
            }
        }
        p += n;
    }
}

/// The slots of what a Windows file asks of others, each with its name.
fn imports(l: &Laid, base: u32, bytes: &[u8], order: Order, wide: bool) -> Vec<(u32, String)> {
    let mut out = Vec::new();
    let Some((at, _)) = table(bytes, order, wide, 1) else { return out };
    let step = if wide { 8 } else { 4 };
    let text = |a: u32| l.image.cstr(a).unwrap_or_default();
    for d in 0..256 {
        let word = |k: u32| l.image.u32(base + at + 20 * d + 4 * k);
        let (Some(names), Some(library), Some(slots)) = (word(0), word(3).filter(|n| *n != 0), word(4)) else { break };
        let from = if names != 0 { names } else { slots };
        for k in 0..4096 {
            let Some(v) = l.image.read(base + from + step * k, step as usize).and_then(|b| order.get(b, 0, step as u8)).filter(|v| *v != 0) else { break };
            let number = v >> (8 * step - 1) & 1 == 1;
            let stem = text(base + library).split('.').next().unwrap_or("").to_string();
            let name = if number { format!("{stem}_{}", v & 0xffff) } else { text(base + v as u32 + 2) };
            out.push((base + slots + step * k, name));
        }
    }
    out
}

/// Whether an ARM file's code is Thumb where nothing says: nearly every ARM instruction is done
/// always, which its highest four bits say.
fn is_thumb(l: &Laid) -> bool {
    let (mut all, mut always) = (0, 0);
    for s in l.image.sections.iter().filter(|s| s.code) {
        for a in (s.va.next_multiple_of(4)..(s.va + s.raw).saturating_sub(3)).step_by(4) {
            all += 1;
            always += usize::from(l.image.u32(a).is_some_and(|w| w >> 28 == 0xe));
        }
    }
    always * 2 < all
}

impl Linked {
    /// The file as it would be without tables for unwinding, as most consoles' programs are.
    #[must_use]
    pub fn without_tables(mut self) -> Self {
        self.starts.retain(|_, end| *end == 0);
        self
    }

    /// The names of what is known to be a library's ([`crate::brought`]). It isn't read, so which of
    /// ARM's two kinds of code it is says nothing of the program's own.
    #[must_use]
    pub fn with(mut self, known: &[crate::brought::Brought]) -> Self {
        for k in known {
            for f in &k.functions {
                self.starts.insert(f.at, if f.size > 0 { f.at + f.size } else { 0 });
                self.laid.functions.retain(|g| g.at != f.at);
                self.laid.functions.push(f.clone());
            }
        }
        self
    }

    /// Find the functions ([`crate::starts`]).
    pub fn functions(mut self, lifter: &Lifter) -> Laid {
        let l = &mut self.laid;
        set_at_start(l, lifter);
        let names: BTreeMap<u32, Named> = l.functions.drain(..).map(|f| (f.at, f)).collect();
        let odd = if l.processor == "arm" { !1 } else { !0 };
        let mut starts = self.starts;
        if l.image.entry != 0 {
            starts.entry(l.image.entry & odd).or_insert(0);
        }
        let usual = if l.coff && l.processor == "x64" { "x64-windows" } else { l.convention.unwrap_or(crate::any::mode(l)) };
        let front = crate::abi::abi(usual).and_then(|a| Front::new(a, lifter, &|r| l.held(r)));
        let (found, never) = Finder::new(&l.image, front, lifter, &l.missing, starts).leaving_out(&self.pieces).find();
        l.never = never;
        // A linker's way to a function of another file is that function.
        let way = |at: u32, end: u32| {
            let to = l.image.read(at, 6).filter(|b| l.coff && end - at == 6 && b[..2] == [0xff, 0x25])?;
            let slot = at.wrapping_add(6).wrapping_add(u32::from_le_bytes(to[2..].try_into().ok()?));
            l.missing.get(&slot).cloned()
        };
        let ways: Vec<(u32, String)> = found.iter().filter_map(|(at, end)| Some((*at, way(*at, *end)?))).filter(|_| l.processor == "x64").collect();
        l.missing.extend(ways.iter().cloned());
        l.pieces = found.iter().filter(|f| l.cleanups.contains_key(f.0)).map(|f| (*f.0, *f.1)).collect();
        l.functions = found
            .into_iter()
            .filter(|(at, _)| !l.cleanups.contains_key(at) && !ways.iter().any(|w| w.0 == *at))
            .map(|(at, end)| {
                let known = names.get(&at);
                Named { at, size: end - at, name: known.map_or(String::new(), |n| n.name.clone()), local: known.is_none_or(|n| n.local), shared: false }
            })
            .collect();
        places(l, lifter);
        self.laid
    }
}

/// What the code a program starts with puts in the registers small data is found from.
fn set_at_start(l: &mut Laid, lifter: &Lifter) {
    let names: &[&'static str] = match l.processor {
        "powerpc" => &["r13", "r2"],
        p if p.starts_with("mips") => &["gp"],
        _ => return,
    };
    let Some(bases) = l.bases.as_mut() else { return };
    let wanted: Vec<(&'static str, u64)> = names.iter().filter(|n| !bases.contains_key(*n)).filter_map(|n| Some((*n, lifter.register(n)?.offset))).collect();
    if wanted.is_empty() || l.image.entry == 0 {
        return;
    }
    let mut known: BTreeMap<(Space, u64), (u64, u32)> = BTreeMap::new();
    let (mut at, mut back) = (l.image.entry, Vec::new());
    for _ in 0..600 {
        let Some(bytes) = l.image.from(at).filter(|_| l.image.is_code(at)) else { break };
        let Ok((ops, n)) = lifter.lift(bytes.get(..32).unwrap_or(bytes), u64::from(at)) else { break };
        let mut next = Some(at + n.max(1));
        for o in &ops {
            let to = o.ins.first().filter(|v| v.space == Space::Ram).map(|v| v.offset as u32);
            match o.code {
                OpCode::Call => {
                    // Not into a function it's in already, nor far.
                    if let Some(t) = to.filter(|t| back.len() < 3 && !back.contains(&(at + n)) && l.image.is_code(*t)) {
                        back.push(at + n);
                        next = Some(t);
                    }
                }
                OpCode::Branch => next = to.or(next),
                OpCode::Return | OpCode::BranchIndirect => next = back.pop(),
                OpCode::BranchConditional | OpCode::Store => {}
                _ => {
                    let Some(out) = &o.out else { continue };
                    let value = |v: &Varnode| match v.space {
                        Space::Const => Some(v.offset),
                        _ => known.get(&(v.space, v.offset)).filter(|k| k.1 == v.size).map(|k| k.0),
                    };
                    let ins: Option<Vec<u64>> = o.ins.iter().map(value).collect();
                    let sizes: Vec<u32> = o.ins.iter().map(|v| v.size).collect();
                    let v = match o.code {
                        OpCode::Copy => ins.map(|i| i[0]),
                        OpCode::Load => None,
                        c => ins.and_then(|i| evaluate(c, &i, &sizes, out.size)),
                    };
                    match v {
                        Some(v) => _ = known.insert((out.space, out.offset), (v, out.size)),
                        None => _ = known.remove(&(out.space, out.offset)),
                    }
                }
            }
        }
        for (name, r) in &wanted {
            // It takes two instructions, and only the last one's result is near anything.
            let near = |v: u32| l.image.sections.iter().any(|s| !s.code && v.wrapping_add(0x8000) >= s.va && v.wrapping_sub(0x8000) < s.va + s.size);
            if let Some((v, 4)) = known.get(&(Space::Register, *r)).copied()
                && near(v as u32)
                && v & 0xffff != 0
            {
                bases.insert(name, v as u32);
            }
        }
        if wanted.iter().all(|w| bases.contains_key(w.0)) {
            return;
        }
        let Some(a) = next else { break };
        at = a;
    }
}

/// PowerPC code that only keeps registers in memory, or takes them from there, for functions that
/// have many to keep: one piece of code for all, called at the first register that's wanted. Each
/// such place with the name GCC's library has for it.
fn keepers(image: &Image) -> Vec<(u32, String)> {
    let mut out = Vec::new();
    for s in image.sections.iter().filter(|s| s.code) {
        let word = |a: u32| image.u32(a).filter(|_| a < s.va + s.raw);
        for a in (s.va..s.va + s.raw).step_by(4) {
            let Some(w) = word(a) else { continue };
            // `stw`, `lwz`, `stfd`, `lfd`, `std` and `ld`.
            let (what, bytes) = match (w >> 26, w & 3) {
                (36, _) => ("savegpr", 4),
                (32, _) => ("restgpr", 4),
                (54, _) => ("savefpr", 8),
                (50, _) => ("restfpr", 8),
                (62, 0) => ("savegpr", 8),
                (58, 0) => ("restgpr", 8),
                _ => continue,
            };
            // From the 14th on, each at its own place below what a register points to.
            if w >> 21 & 31 != 14 || !matches!(w >> 16 & 31, 1 | 11 | 12) || w & 0x8000 == 0 {
                continue;
            }
            let expected = |k: u32| w.wrapping_add(k * (0x20_0000 + bytes));
            let run = (0..18).take_while(|k| word(a + 4 * k) == Some(expected(*k))).count() as u32;
            // The way back may be read before the last ones.
            let rest: Vec<u32> = (run..run + 7).map_while(|k| word(a + 4 * k)).collect();
            let Some(end) = rest.iter().position(|w| *w == 0x4e80_0020) else { continue };
            // The way back, kept or taken along, and the stack given back.
            let along = |w: &u32| {
                let (kind, first, second) = (w >> 26, w >> 21 & 31, w >> 16 & 31);
                matches!(kind, 32 | 36 | 58 | 62) && matches!(first, 0 | 12) && matches!(second, 1 | 11 | 12)
                    || matches!(w, 0x7c08_03a6 | 0x7d88_03a6 | 0x7d61_5b78 | 0x7d81_6378)
                    || (run..18).any(|k| *w == expected(k))
            };
            if run >= 15 && rest[..end].iter().all(along) {
                let named = if run == 17 { 18 } else { run };
                out.extend((0..named).map(|k| (a + 4 * k, format!("_{what}_{}", 14 + k))));
            }
        }
    }
    out
}

/// The addresses in x86 code, as an object file would have them: places a linker filled in.
fn places(l: &mut Laid, lifter: &Lifter) {
    if !l.processor.starts_with('x') {
        return;
    }
    let little = Order { big: false };
    let mut found: Vec<Fix> = Vec::new();
    for f in &l.functions {
        let whole = Function { entry: f.at, end: f.at + f.size, ..Function::default() };
        let Some(c) = Code::read(&l.image, &whole, &BTreeMap::new(), &BTreeSet::new(), lifter) else { continue };
        for o in &c.ops {
            let at = o.addr as u32;
            let Some(n) = c.instructions.get(&at).copied() else { continue };
            let Some(bytes) = l.image.read(at, n as usize) else { continue };
            for v in o.ins.iter().filter(|v| matches!(v.space, Space::Const | Space::Ram)) {
                let to = v.offset as u32;
                let outside = !(f.at..f.at + f.size).contains(&to);
                if !outside || v.offset >> 32 != 0 || !(l.image.mapped(to) || l.missing.contains_key(&to)) {
                    continue;
                }
                for k in 1..n.saturating_sub(3) {
                    let held = little.get(bytes, k as usize, 4).unwrap_or(0) as u32;
                    let rest = n - k;
                    let far = held == to.wrapping_sub(at + n);
                    if !far && held != to {
                        continue;
                    }
                    let (form, kind, add) = match (far, l.coff) {
                        (false, _) => (Form::Whole(4), 1, 0),
                        (true, true) => (Form::Far(4, rest as i8), 4, 0),
                        (true, false) => (Form::Far(4, 0), 2, -i64::from(rest)),
                    };
                    found.push(Fix { at: at + k, form, kind, name: None, symbol: to, add, slot: false });
                    break;
                }
            }
        }
    }
    l.fixes = found.into_iter().map(|x| (x.at, x)).collect();
}

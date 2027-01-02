//! Object files and static libraries: each member's sections put at addresses made up for them,
//! with what a linker would fill in filled in, so that they read as a program does.

use crate::field::{Form, Order, coff, elf};
use crate::image::{Image, SLOTS, Section};
use object::read::archive::ArchiveFile;
use object::{
    Architecture, BinaryFormat, FileFlags, FileKind, Object as _, ObjectComdat as _, ObjectSection as _, ObjectSymbol as _, RelocationFlags, RelocationTarget,
    SectionKind, SymbolKind,
};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Where the first section goes.
pub(crate) const BASE: u32 = 0x0040_1000;

/// A place a linker fills in.
#[derive(Debug, Clone, PartialEq)]
pub struct Fix {
    pub at: u32,
    pub form: Form,
    /// The format's own number for this kind of relocation.
    pub kind: u32,
    /// What it is to: a symbol's name, or none for a place in the file that has no name of its own.
    pub name: Option<String>,
    /// The symbol's address here, and how far past it.
    pub symbol: u32,
    pub add: i64,
    /// To the symbol's slot in the table of addresses.
    pub slot: bool,
}

impl Fix {
    pub fn to(&self) -> u32 {
        self.symbol.wrapping_add(self.add as u32)
    }
}

/// A function the file names.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Named {
    pub at: u32,
    /// Zero when the file doesn't say.
    pub size: u32,
    pub name: String,
    /// The file's own only: no other can call it.
    pub local: bool,
    /// Kept once however many files have it.
    pub shared: bool,
}

/// One object file, laid out.
#[derive(Debug, Clone, Default)]
pub struct Laid {
    /// The member's name in its library, or empty.
    pub member: String,
    pub image: Image,
    /// As [`crate::pcode::processor`] names it.
    pub processor: &'static str,
    pub functions: Vec<Named>,
    /// Its other named places.
    pub data: BTreeMap<u32, String>,
    /// Names it uses and doesn't have, at addresses of their own.
    pub missing: BTreeMap<u32, String>,
    pub fixes: BTreeMap<u32, Fix>,
    /// The value of the register small data is found from.
    pub gp: u32,
    /// The same for each such register of a linked program, as far as it's known.
    pub bases: Option<BTreeMap<&'static str, u32>>,
    /// Kinds of relocation that aren't known, and how many.
    pub unknown: BTreeMap<u32, u32>,
    /// The calling convention it says it has, by [`crate::abi::Abi`]'s name.
    pub convention: Option<&'static str>,
    /// Whether it's in Windows' format.
    pub coff: bool,
    /// Which addresses hold Thumb code, where that changes.
    pub thumb: BTreeMap<u32, bool>,
    /// Functions that were found never to come back by what's after calls of them, and single
    /// calls that don't ([`crate::flow::site`]).
    pub never: BTreeSet<u32>,
    /// What others know some of its functions as.
    /// The pieces of code any file may hold its own copy of, as a template's: a linker keeps one.
    pub copies: std::collections::BTreeSet<u32>,
    pub exports: BTreeMap<u32, String>,
    /// Pieces of functions that the compiler made for when something is thrown ([`crate::cleanups`]).
    pub cleanups: BTreeMap<u32, (u32, crate::cleanups::Piece)>,
    /// Where each of those that's in the code ends.
    pub pieces: BTreeMap<u32, u32>,
}

pub(crate) fn processor(f: &object::File<'_>, bytes: &[u8]) -> Option<&'static str> {
    // The library that reads the file has no name for this one.
    if f.format() == BinaryFormat::Elf && (Order { big: !f.is_little_endian() }).get(bytes, 18, 2) == Some(u64::from(object::elf::EM_SH)) {
        return Some(if f.is_little_endian() { "shel" } else { "sh" });
    }
    Some(match (f.architecture(), f.is_little_endian()) {
        (Architecture::I386, _) => "x86",
        (Architecture::X86_64 | Architecture::X86_64_X32, _) => "x64",
        (Architecture::Arm, true) => "arm",
        (Architecture::Aarch64, true) => "arm64",
        (Architecture::PowerPc, false) => "powerpc",
        (Architecture::PowerPc64, false) => "powerpc64",
        (Architecture::M68k, _) => "68k",
        (Architecture::Mips, false) => "mips",
        // The PlayStation 2's main processor.
        (Architecture::Mips, true) if mips_flags(f) & 0x00ff_0000 == 0x0092_0000 => "mipsee",
        (Architecture::Mips, true) => "mipsel",
        _ => return None,
    })
}

fn mips_flags(f: &object::File<'_>) -> u32 {
    if let FileFlags::Elf { e_flags, .. } = f.flags() { e_flags } else { 0 }
}

/// The name relocations go by: they don't change with the order of bytes.
fn family(processor: &str) -> &str {
    if processor.starts_with("mips") { "mips" } else { processor.strip_suffix("el").unwrap_or(processor) }
}

/// Read an object file, or each of a static library's.
pub fn read(bytes: &[u8]) -> Result<Vec<Laid>, String> {
    if crate::omf::is(bytes) {
        return crate::omf::read(bytes);
    }
    if crate::ecoff::is(bytes) {
        return one(&crate::ecoff::as_elf(bytes)?).map(|l| vec![l]);
    }
    if crate::xcoff::is(bytes) {
        return crate::xcoff::read(bytes).map(|l| vec![l]);
    }
    if bytes.starts_with(&XBOX360) || FileKind::parse(bytes).map_err(|e| e.to_string())? != FileKind::Archive {
        return one(bytes).map(|l| vec![l]);
    }
    let a = ArchiveFile::parse(bytes).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for m in a.members() {
        let m = m.map_err(|e| e.to_string())?;
        let name = String::from_utf8_lossy(m.name()).into_owned();
        // An import library's members only name what a DLL has.
        match one(m.data(bytes).map_err(|e| format!("{name}: {e}"))?) {
            Ok(l) => out.push(Laid { member: name, ..l }),
            Err(e) => log::debug!("{name}: {e}"),
        }
    }
    Ok(out)
}

/// Which stretch of memory a section goes in, lowest first.
fn rank(s: &object::Section<'_, '_>) -> Option<u8> {
    let name = s.name().unwrap_or("");
    let small = [".sdata", ".sbss", ".lit4", ".lit8", ".toc"].iter().any(|p| name.starts_with(p));
    Some(match s.kind() {
        SectionKind::Text => 0,
        k if small => 3 + u8::from(k == SectionKind::UninitializedData),
        SectionKind::ReadOnlyData | SectionKind::ReadOnlyString | SectionKind::ReadOnlyDataWithRel => 1,
        SectionKind::Data | SectionKind::Tls => 2,
        SectionKind::UninitializedData | SectionKind::UninitializedTls | SectionKind::Common => 5,
        // Some old assemblers leave out that it's in memory at all.
        _ if matches!(name, ".rodata" | ".rdata") => 1,
        _ => return None,
    })
}

/// A file's sections in the order they're put in memory, and where each is.
type Placed<'d, 'f> = (Vec<(u8, object::Section<'d, 'f>)>, HashMap<usize, u32>);

fn sections<'d, 'f>(f: &'f object::File<'d>, l: &mut Laid) -> Result<Placed<'d, 'f>, String> {
    let mut list: Vec<_> = f.sections().filter(|s| s.size() > 0).filter_map(|s| Some((rank(&s)?, s))).collect();
    list.sort_by_key(|(r, s)| (*r, s.index().0));
    let (mut at, mut last, mut placed) = (BASE, 0, HashMap::new());
    for (r, s) in &list {
        if *r != last {
            at = at.next_multiple_of(0x1000);
            last = *r;
        }
        at = at.next_multiple_of((s.align().clamp(1, 0x1000) as u32).max(16));
        let data = if *r >= 4 { Vec::new() } else { s.uncompressed_data().map_err(|e| e.to_string())?.into_owned() };
        let size = u32::try_from(s.size()).map_err(|e| e.to_string())?;
        let offset = l.image.data.len() as u32;
        let name = s.name().unwrap_or("").to_string();
        let writable = *r >= 2 && !name.starts_with(".lit");
        l.image.sections.push(Section { name, va: at, size, offset, raw: data.len() as u32, code: *r == 0, writable });
        l.image.data.extend(data);
        placed.insert(s.index().0, at);
        if *r == 3 && l.gp == 0 {
            l.gp = at.wrapping_add(0x7ff0);
        }
        at = at.checked_add(size).ok_or("too big")?;
    }
    Ok((list, placed))
}

/// How a COFF file for the Xbox 360 starts. The library that reads the file has no name for it.
const XBOX360: [u8; 2] = [0xf2, 0x01];

fn one(bytes: &[u8]) -> Result<Laid, String> {
    let xbox = bytes.starts_with(&XBOX360);
    // Everything around the code is as in any other COFF file.
    let named = if xbox { [&object::pe::IMAGE_FILE_MACHINE_I386.to_le_bytes(), &bytes[2..]].concat() } else { Vec::new() };
    let f = object::File::parse(if xbox { &named[..] } else { bytes }).map_err(|e| e.to_string())?;
    let processor =
        if xbox { Some("powerpc64") } else { processor(&f, bytes) }.ok_or_else(|| format!("a processor that isn't known: {:?}", f.architecture()))?;
    let order = Order { big: xbox || !f.is_little_endian() };
    let mut l = Laid { processor, coff: f.format() == BinaryFormat::Coff, ..Laid::default() };
    l.image.big = order.big;
    if processor == "mipsel" && mips_flags(&f) & 0xf000 == 0x3000 {
        l.convention = Some("mipsel-eabi");
    }
    if xbox {
        l.convention = Some("xbox360");
    }
    let (list, placed) = sections(&f, &mut l)?;
    let first = l.image.sections.iter().map(|s| s.va + s.size).max().unwrap_or(BASE).next_multiple_of(0x1000);
    if l.gp == 0 {
        l.gp = first.wrapping_add(0x7ff0);
    }
    let described = descriptors(&f, &placed);
    for c in f
        .comdats()
        .filter(|c| matches!(c.kind(), object::ComdatKind::Any | object::ComdatKind::SameSize | object::ComdatKind::ExactMatch | object::ComdatKind::Largest))
    {
        // Asking for its sections goes through the whole file each time.
        let of = f.symbol_by_index(c.symbol()).ok().and_then(|s| s.section_index());
        l.copies.extend(of.and_then(|s| placed.get(&s.0)));
    }
    // Names it hasn't got, common ones too, one after another.
    let (mut at, mut where_is) = (first, HashMap::new());
    for s in f.symbols() {
        let name = s.name().unwrap_or("").to_string();
        if let Some(sec) = s.section_index() {
            // The pieces that clean up after an exception are parts of other functions.
            if l.coff && f.section_by_index(sec).is_ok_and(|x| x.name() == Ok(".text$x")) {
                continue;
            }
            let Some(base) = placed.get(&sec.0) else { continue };
            let own = f.section_by_index(sec).map_or(0, |x| x.address());
            let mut a = base.wrapping_add(s.address().wrapping_sub(own) as u32);
            // ARM's own tools mark other things in the code too: pointers to functions, calls by one.
            if processor == "arm" && matches!(name.split('.').next(), Some("$t" | "$a" | "$d" | "$p" | "$f" | "$b" | "$m")) {
                if name.starts_with("$t") || name.starts_with("$a") {
                    l.thumb.insert(a, name.starts_with("$t"));
                }
                continue;
            }
            // A function's name is its description's: the function itself is where that says.
            if s.kind() != SymbolKind::Section {
                a = described.get(&a).copied().unwrap_or(a);
            }
            let code = l.image.is_code(a);
            if processor == "arm" && code && s.kind() == SymbolKind::Text && a & 1 == 1 {
                a &= !1;
                l.thumb.insert(a, true);
            }
            where_is.insert(s.index().0, a);
            if name.is_empty() || matches!(s.kind(), SymbolKind::Section | SymbolKind::File) {
                continue;
            }
            // Visual C++ names the places a function jumps to as it does functions.
            if l.coff && name.starts_with('$') {
                continue;
            }
            // Some assemblers name a function like any label.
            let label = s.kind() == SymbolKind::Unknown && !name.starts_with(['.', '$']) && !name.contains("compiled");
            if code && (s.kind() == SymbolKind::Text || label) {
                l.functions.push(Named { at: a, size: s.size() as u32, name, local: s.is_local(), shared: s.is_weak() });
            } else if !code {
                l.data.entry(a).or_insert(name);
            }
        } else if (s.is_undefined() || s.is_common()) && !name.is_empty() {
            let size = if s.is_common() { (s.size() as u32).max(1) } else { 16 };
            where_is.insert(s.index().0, at);
            if s.is_common() {
                l.data.insert(at, name)
            } else {
                l.missing.insert(at, name)
            };
            at = at.wrapping_add(size).next_multiple_of(16);
        }
    }
    if let ("x86" | "arm", Some((a, _))) = (processor, l.missing.iter().find(|m| m.1 == "_GLOBAL_OFFSET_TABLE_")) {
        l.gp = *a;
    }
    if let ("powerpc", Some((a, _))) = (processor, l.missing.iter().find(|m| m.1 == "_GLOBAL_OFFSET_TABLE_")) {
        l.gp = *a;
        // The word in front of it is an instruction, for code that asks where the table is.
        let offset = l.image.data.len() as u32;
        l.image.data.extend(0x4e80_0021u32.to_be_bytes());
        l.image.sections.push(Section { name: "back".into(), va: *a - 4, size: 4, offset, raw: 4, code: true, writable: false });
    }
    if at > first {
        l.image.sections.push(Section { name: "outside".into(), va: first, size: at - first, offset: 0, raw: 0, code: false, writable: true });
    }
    l.functions.sort_by_key(|f| (f.at, f.local));
    l.functions.dedup_by_key(|n| n.at);
    for (r, s) in &list {
        if *r < 4 {
            find_fixes(&f, s, &placed, &where_is, order, &mut l)?;
        }
    }
    fill(&mut l, order, at.next_multiple_of(0x1000))?;
    if l.processor == "powerpc" && l.convention.is_none() && is_soft(&l) {
        l.convention = Some("powerpc-soft");
    }
    if family(l.processor) == "mips" {
        find_unnamed(&mut l);
    }
    if l.processor == "mipsel" && l.convention.is_none() && !has_fractions(&l) {
        l.convention = Some("mipsel-soft");
    }
    Ok(l)
}

/// Whether PowerPC code calls functions for fractions and never has the processor work on one.
fn is_soft(l: &Laid) -> bool {
    let fraction = |n: &String| crate::helpers::helper(n).is_some_and(|d| matches!(d.op, crate::pcode::OpCode::Float(_)));
    // Conversions of whole numbers of eight bytes are called for either way.
    let calls = l.missing.values().any(|n| fraction(n) && !n.contains("di"));
    let own = |s: &Section| (s.va..s.va + s.raw).step_by(4).any(|a| l.image.u32(a).is_some_and(|w| matches!(w >> 26, 48..=55 | 59 | 63)));
    calls && !l.image.sections.iter().filter(|s| s.code).any(own)
}

/// Whether any MIPS code uses the processor for fractions.
fn has_fractions(l: &Laid) -> bool {
    let words = |s: &Section| (s.va..s.va + s.raw).step_by(4).any(|a| l.image.u32(a).is_some_and(|w| matches!(w >> 26, 0x11 | 0x31 | 0x35 | 0x39 | 0x3d)));
    l.image.sections.iter().filter(|s| s.code).any(words)
}

/// SGI's compilers name no function that's the file's own: each is what's left after another's end.
fn find_unnamed(l: &mut Laid) {
    let own = |a: u32| Named { at: a, size: 0, name: format!("static_{a:x}"), local: true, shared: false };
    for s in l.image.sections.iter().filter(|s| s.code && s.raw > 0) {
        let k = l.functions.partition_point(|f| f.at < s.va);
        if l.functions.get(k).is_some_and(|f| f.at > s.va && f.at < s.va + s.size) {
            l.functions.insert(k, own(s.va));
        }
    }
    let mut k = 0;
    while let Some(f) = l.functions.get(k) {
        let limit = l.image.section(f.at).map_or(f.at, |s| s.va + s.raw);
        let end = l.functions.get(k + 1).map_or(limit, |n| n.at.min(limit));
        let past = if f.size == 0 { mips_end(l, f.at, end) } else { Some(f.at + f.size) };
        let next = past.and_then(|p| (p..end).step_by(4).find(|a| l.image.u32(*a).is_some_and(|w| w != 0)));
        k += 1;
        if let Some(a) = next {
            l.functions.insert(k, own(a));
        }
    }
}

/// Where a MIPS function's code ends, going by the first return no jump goes past.
fn mips_end(l: &Laid, at: u32, end: u32) -> Option<u32> {
    let mut far = at;
    // The last place outside the code that was used, and the last bound tested for.
    let (mut table, mut most) = (None, 0);
    for a in (at..end).step_by(4) {
        let w = l.image.u32(a)?;
        let near = (a + 4).wrapping_add(((w as i16 as i32) << 2) as u32);
        match w >> 26 {
            1 | 4..=7 | 0x14..=0x17 => far = far.max(near),
            0x11 if w >> 21 & 0x1f == 8 => far = far.max(near),
            2 => far = far.max((a & 0xf000_0000) | (w & 0x3ff_ffff) << 2).min(end),
            0xb => most = w & 0xffff,
            0 if w & 0x3f == 8 && w >> 21 & 0x1f == 31 && a + 8 > far => {
                // Without optimisation a last return is there that nothing gets to.
                let (mut last, called) = (a + 8, |a: u32| l.fixes.values().any(|x| x.to() == a));
                while last + 8 <= end && l.image.u32(last) == Some(0x03e0_0008) && l.image.u32(last + 4) == Some(0) && !called(last) {
                    last += 8;
                }
                return Some(last);
            }
            0 if w & 0x3f == 8 && w >> 21 & 0x1f != 31 => {
                let to = (0..most).filter_map(|n| l.fixes.get(&(table? + 4 * n))).map(Fix::to).filter(|t| (at..end).contains(t));
                far = to.max().map_or(far, |t| far.max(t));
            }
            _ => {}
        }
        if let Some(x) = l.fixes.get(&a).filter(|x| matches!(x.form, Form::Low(_)) && !l.image.is_code(x.to())) {
            table = Some(x.to());
        }
    }
    None
}

/// Where the code of each function that has a description is, by where that is.
fn descriptors(f: &object::File<'_>, placed: &HashMap<usize, u32>) -> HashMap<u32, u32> {
    let mut out = HashMap::new();
    let Some(s) = f.section_by_name(".opd") else { return out };
    let Some(base) = placed.get(&s.index().0) else { return out };
    for (offset, r) in s.relocations() {
        let RelocationTarget::Symbol(i) = r.target() else { continue };
        let Ok(y) = f.symbol_by_index(i) else { continue };
        let Some(code) = y.section_index().and_then(|k| placed.get(&k.0)) else { continue };
        if matches!(r.flags(), RelocationFlags::Elf { r_type: object::elf::R_PPC64_ADDR64 }) {
            out.insert(base.wrapping_add(offset as u32), code.wrapping_add(y.address() as u32).wrapping_add(r.addend() as u32));
        }
    }
    out
}

/// The places of one section a linker fills in, each with its whole number to add.
fn find_fixes(
    f: &object::File<'_>,
    s: &object::Section<'_, '_>,
    placed: &HashMap<usize, u32>,
    where_is: &HashMap<usize, u32>,
    order: Order,
    l: &mut Laid,
) -> Result<(), String> {
    let family = family(l.processor);
    let Some(base) = placed.get(&s.index().0).copied() else { return Ok(()) };
    let Some(start) = l.image.section(base).map(|x| x.offset) else { return Ok(()) };
    // Upper halves whose lower one comes later: the place, the symbol, the number so far.
    let mut waiting: Vec<(u32, u32, i64)> = Vec::new();
    // Whether the last half seen of each symbol was a lower one: what waited has it then.
    let mut paired: BTreeSet<u32> = BTreeSet::new();
    // A COFF file for PowerPC says the lower half of an upper one's number after it.
    let mut upper: Option<u32> = None;
    for (offset, r) in s.relocations() {
        let offset = offset as u32;
        if let (true, RelocationFlags::Coff { typ: object::pe::IMAGE_REL_PPC_PAIR }) = (family == "powerpc64", r.flags()) {
            if let (Some(x), RelocationTarget::Symbol(low)) = (upper.take().and_then(|u| l.fixes.get_mut(&u)), r.target()) {
                x.add += i64::from(low.0 as i16);
            }
            continue;
        }
        let (kind, form) = match r.flags() {
            RelocationFlags::Elf { r_type } => (r_type, elf(family, r_type)),
            RelocationFlags::Coff { typ } => (u32::from(typ), coff(family, u32::from(typ)).map(|f| (f, false))),
            _ => (u32::MAX, None),
        };
        let Some((form, slot)) = form else {
            *l.unknown.entry(kind).or_default() += 1;
            continue;
        };
        let (name, symbol) = match r.target() {
            RelocationTarget::Symbol(i) => {
                let Some(a) = where_is.get(&i.0).copied() else { continue };
                let y = f.symbol_by_index(i).map_err(|e| e.to_string())?;
                (y.name().ok().filter(|n| !n.is_empty() && y.kind() != SymbolKind::Section).map(str::to_string), a)
            }
            RelocationTarget::Section(i) => match placed.get(&i.0) {
                Some(a) => (None, *a),
                None => continue,
            },
            _ => continue,
        };
        if form == Form::Nothing {
            continue;
        }
        let at = base.wrapping_add(offset);
        let mut add = r.addend();
        // Which table of addresses the way there may need, not a distance.
        if (family, kind) == ("powerpc", 18) {
            add = 0;
        }
        if r.has_implicit_addend() || f.format() == BinaryFormat::Coff {
            add = form.held(order, &l.image.data, (start + offset) as usize).ok_or("a relocation outside its section")?;
            // What such a file has in a branch is counted from the section's start.
            if family == "powerpc64" && l.coff && matches!(form, Form::Branch { .. }) {
                add += i64::from(offset);
            }
            if family == "mips" {
                match form {
                    Form::High { .. } => {
                        if paired.remove(&symbol) {
                            waiting.retain(|w| w.1 != symbol);
                        }
                        waiting.push((at, symbol, add));
                    }
                    Form::Small(_) if slot && name.is_none() => {
                        add <<= 16;
                        waiting.push((at, symbol, add));
                    }
                    Form::Low(_) => {
                        let first = paired.insert(symbol);
                        for (h, _, high) in waiting.iter().filter(|w| w.1 == symbol && first) {
                            if let Some(x) = l.fixes.get_mut(h) {
                                x.add = high.wrapping_add(add);
                            }
                        }
                        add += waiting.iter().rev().find(|w| w.1 == symbol).map_or(0, |w| w.2);
                    }
                    _ => {}
                }
            }
        }
        upper = matches!(form, Form::High { .. }).then_some(at);
        l.fixes.insert(at, Fix { at, form, kind, name, symbol, add, slot });
    }
    Ok(())
}

/// Write every place, now that each half of an address knows the other; the slots go at `table`.
pub(crate) fn fill(l: &mut Laid, order: Order, table: u32) -> Result<(), String> {
    let wide = matches!(l.processor, "x64" | "arm64" | "powerpc64");
    let mut slots: BTreeMap<u32, u32> = BTreeMap::new();
    for x in l.fixes.values() {
        let mut to = x.to();
        if x.slot {
            // One slot does for all of a file's own data within reach of it.
            let holds = match (family(l.processor), x.form) {
                ("mips", Form::Small(_)) if x.name.is_none() => to.wrapping_add(0x8000) & !0xffff,
                ("powerpc", _) => to,
                _ => x.symbol,
            };
            let next = table + 8 * slots.len() as u32;
            to = *slots.entry(holds).or_insert(next);
            if let Form::Far(..) = x.form {
                to = to.wrapping_add(x.add as u32);
            }
        }
        let Some((va, offset)) = l.image.section(x.at).map(|s| (s.va, s.offset)) else { continue };
        if matches!(x.form, Form::Whole(4 | 8)) {
            l.image.relocs.insert(x.at);
        }
        x.form.write(order, &mut l.image.data, (offset + x.at - va) as usize, x.at, to, l.gp).ok_or("a relocation outside its section")?;
    }
    if !slots.is_empty() {
        let (offset, size) = (l.image.data.len() as u32, 8 * slots.len() as u32);
        l.image.data.resize((offset + size) as usize, 0);
        for (to, at) in &slots {
            order.put(&mut l.image.data, (offset + at - table) as usize, if wide { 8 } else { 4 }, u64::from(*to));
        }
        l.image.sections.push(Section { name: SLOTS.into(), va: table, size, offset, raw: size, code: false, writable: false });
    }
    Ok(())
}

impl Laid {
    /// What a register that small data is found from holds, where that's known.
    pub fn held(&self, register: &str) -> Option<u32> {
        self.bases.as_ref().map_or(Some(self.gp), |b| b.get(register).copied())
    }

    /// How far a function's code goes: what the file says, or up to the next one.
    pub fn extent(&self, at: u32) -> u32 {
        let k = self.functions.partition_point(|f| f.at < at);
        let Some(f) = self.functions.get(k).filter(|f| f.at == at) else { return 0 };
        if f.size > 0 {
            return f.size;
        }
        let end = self.image.section(at).map_or(at, |s| s.va + s.size);
        self.functions.get(k + 1).map_or(end, |n| n.at.min(end)) - at
    }

    pub fn is_thumb(&self, at: u32) -> bool {
        self.thumb.range(..=at).next_back().is_some_and(|t| *t.1)
    }

    /// The file without its own names, as a program would be. What it uses from outside keeps its
    /// name, as a program's imports do.
    #[must_use]
    pub fn stripped(mut self) -> Self {
        self.data.clear();
        for f in &mut self.functions {
            f.name.clear();
        }
        for x in self.fixes.values_mut().filter(|x| !self.missing.contains_key(&x.symbol)) {
            x.name = None;
        }
        self
    }
}

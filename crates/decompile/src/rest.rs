//! What isn't written as source, as an object file: the original's data, and the functions that
//! couldn't be decompiled, as they were. With it, what's compiled links into the same kind of file
//! the original was.

use crate::field::{Form, Order};
use crate::laid::{Fix, Laid};
use object::write::{Object, Relocation, StandardSection, Symbol, SymbolId, SymbolSection};
use object::{Architecture, BinaryFormat, Endianness, RelocationFlags, SectionKind, SymbolFlags, SymbolKind, SymbolScope};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// How source and objects name each address: what's outside goes by its own name, as do functions
/// others can call; the rest by where it is.
pub fn names(l: &Laid) -> BTreeMap<u32, String> {
    let mut out: BTreeMap<u32, String> = l.missing.iter().map(|(a, n)| (*a, n.clone())).collect();
    out.extend(l.functions.iter().filter(|f| !f.local && !f.name.is_empty()).map(|f| (f.at, f.name.clone())));
    out
}

/// A name as the compiler's language has it, without the underscore some formats put before it.
fn spoken<'a>(l: &Laid, n: &'a str) -> &'a str {
    if l.coff && l.processor == "x86" { n.strip_prefix('_').unwrap_or(n) } else { n }
}

/// Lines that give source its names for linking.
pub fn defines(l: &Laid, text: &str) -> String {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let used: BTreeSet<&str> = text.split(|c| !word(c)).filter(|w| w.starts_with("sub_") || w.starts_with("DAT_")).collect();
    let mut out = String::new();
    for (a, n) in names(l) {
        let n = spoken(l, &n);
        if n.is_empty() || !n.chars().all(word) || n.starts_with(|c: char| c.is_ascii_digit()) {
            continue;
        }
        for kind in ["sub_", "DAT_"] {
            let own = format!("{kind}{a:08x}");
            if used.contains(own.as_str()) {
                out.push_str(&format!("#define {own} {n}\n"));
            }
        }
    }
    out
}

fn machine(l: &Laid) -> Option<(Architecture, Endianness)> {
    Some(match l.processor {
        "x86" => (Architecture::I386, Endianness::Little),
        "x64" => (Architecture::X86_64, Endianness::Little),
        "arm" | "thumb" => (Architecture::Arm, Endianness::Little),
        "arm64" => (Architecture::Aarch64, Endianness::Little),
        "powerpc" => (Architecture::PowerPc, Endianness::Big),
        "68k" => (Architecture::M68k, Endianness::Big),
        "mips" => (Architecture::Mips, Endianness::Big),
        "mipsel" => (Architecture::Mips, Endianness::Little),
        _ => return None,
    })
}

struct Rest<'a> {
    l: &'a Laid,
    names: BTreeMap<u32, String>,
    kept: BTreeSet<u32>,
    o: Object<'static>,
    symbols: HashMap<u32, SymbolId>,
    places: Vec<(u32, u32, object::write::SectionId, u64)>,
}

/// The object: `kept` are the functions to leave as they were, `wanted` the names compiled code
/// asks for.
pub fn object(l: &Laid, kept: &BTreeSet<u32>, wanted: &BTreeSet<String>) -> Result<Vec<u8>, String> {
    let (architecture, order) = machine(l).ok_or_else(|| format!("no object can be written for {}", l.processor))?;
    let format = if l.coff { BinaryFormat::Coff } else { BinaryFormat::Elf };
    let mut r = Rest { l, names: names(l), kept: kept.clone(), o: Object::new(format, architecture, order), symbols: HashMap::new(), places: Vec::new() };
    r.o.flags = object::FileFlags::None;
    r.sections();
    let own = |n: &String| n.strip_prefix('_').unwrap_or(n).get(4..).and_then(|h| u32::from_str_radix(h, 16).ok());
    for a in wanted.iter().filter_map(own) {
        r.symbol(a);
    }
    r.fixes()?;
    r.o.write().map_err(|e| e.to_string())
}

impl Rest<'_> {
    /// Put the data and the functions kept in sections.
    fn sections(&mut self) {
        for s in &self.l.image.sections {
            // The compiler makes new tables for finding the way back out of a function.
            let ways = [".eh_frame", ".pdata", ".xdata", ".sframe"].iter().any(|n| s.name.starts_with(n));
            if ways || s.name == "outside" || s.name == "addresses" {
                continue;
            }
            let bytes = self.l.image.data.get(s.offset as usize..(s.offset + s.raw) as usize).unwrap_or(&[]);
            if s.code {
                let text = self.o.section_id(StandardSection::Text);
                for f in self.kept.range(s.va..s.va + s.size).copied().collect::<Vec<_>>() {
                    let n = self.l.extent(f);
                    let from = (f - s.va) as usize;
                    let Some(code) = bytes.get(from..from + n as usize) else { continue };
                    let at = self.o.append_section_data(text, code, 16);
                    self.places.push((f, f + n, text, at));
                }
                continue;
            }
            let id = if s.raw == 0 && s.size > 0 {
                self.o.section_id(StandardSection::UninitializedData)
            } else {
                let kind = if s.writable { SectionKind::Data } else { SectionKind::ReadOnlyData };
                self.o.add_section(Vec::new(), s.name.clone().into_bytes(), kind)
            };
            let at = if s.raw == 0 { self.o.append_section_bss(id, u64::from(s.size), 16) } else { self.o.append_section_data(id, bytes, 16) };
            self.places.push((s.va, s.va + s.size, id, at));
        }
    }

    fn place(&self, a: u32) -> Option<(object::write::SectionId, u64)> {
        // One past the end is still the end's.
        let inside = self.places.iter().find(|p| a >= p.0 && a < p.1).or_else(|| self.places.iter().find(|p| a == p.1))?;
        Some((inside.2, inside.3 + u64::from(a - inside.0)))
    }

    fn symbol(&mut self, a: u32) -> SymbolId {
        if let Some(s) = self.symbols.get(&a) {
            return *s;
        }
        let function = self.l.functions.iter().any(|f| f.at == a);
        let name = self.names.get(&a).cloned().unwrap_or_else(|| {
            let under = if self.l.coff && self.l.processor == "x86" { "_" } else { "" };
            format!("{under}{}_{a:08x}", if function { "sub" } else { "DAT" })
        });
        // The writer puts the format's own underscore before a name.
        let name = spoken(self.l, &name).to_string();
        let place = self.place(a);
        let (section, value) = place.map_or((SymbolSection::Undefined, 0), |(s, at)| (SymbolSection::Section(s), at));
        let kind = if function { SymbolKind::Text } else { SymbolKind::Data };
        let id = self.o.add_symbol(Symbol {
            name: name.into_bytes(),
            value,
            size: 0,
            kind,
            scope: SymbolScope::Dynamic,
            weak: false,
            section,
            flags: SymbolFlags::None,
        });
        self.symbols.insert(a, id);
        id
    }

    fn fixes(&mut self) -> Result<(), String> {
        for f in self.kept.clone() {
            self.symbol(f);
        }
        let order = Order { big: self.l.image.big };
        let all: Vec<Fix> = self.l.fixes.values().cloned().collect();
        for x in all {
            let Some((section, offset)) = self.place(x.at) else { continue };
            // Into the middle of a function that's source now: only its own table of jumps did that.
            let to = x.symbol;
            let whole = x.to();
            let own = self.l.missing.contains_key(&to) || self.l.functions.iter().any(|f| f.at == to);
            let (to, add) = if own { (to, x.add) } else { (whole, 0) };
            let base = x.name.is_none() && matches!(x.form, Form::Far(..) | Form::Branch { .. });
            let (to, add) = if base { (x.symbol, x.add) } else { (to, add) };
            if !self.l.missing.contains_key(&to) && self.l.image.is_code(to) && self.place(to).is_none() && !self.l.functions.iter().any(|f| f.at == to) {
                continue;
            }
            let symbol = self.symbol(to);
            let implicit = self.l.coff || matches!(self.l.processor, "x86" | "arm" | "thumb" | "mips" | "mipsel");
            let flags = if self.l.coff { RelocationFlags::Coff { typ: x.kind as u16 } } else { RelocationFlags::Elf { r_type: x.kind } };
            if implicit {
                let data = self.o.section_mut(section).data_mut();
                hold(x.form, order, data, offset as usize, add).ok_or("a relocation outside its section")?;
            }
            let addend = if implicit { 0 } else { add };
            self.o.add_relocation(section, Relocation { offset, symbol, addend, flags }).map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

/// Write the number to add where the instruction keeps it.
fn hold(form: Form, order: Order, data: &mut [u8], at: usize, add: i64) -> Option<()> {
    form.write(order, data, at, 0, add as u32, 0)?;
    // What the form takes off for the place is already in the number.
    if let (Form::Far(..) | Form::Branch { .. } | Form::Whole(_), Some(have)) = (form, form.held(order, data, at)) {
        let more = add.wrapping_sub(have);
        if more != 0 {
            form.write(order, data, at, 0, add.wrapping_add(more) as u32, 0)?;
        }
    }
    Some(())
}

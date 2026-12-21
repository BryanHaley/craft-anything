//! Which source line made an instruction, from what a compiler says of its own object: its DWARF
//! line table, or Microsoft's listing (`/FAsc`), which interleaves source with machine code.

use std::collections::HashMap;

/// The line of source an instruction came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceLine {
    /// The file as the compiler names it; `None` when it doesn't say.
    pub file: Option<String>,
    pub line: u64,
    /// The function the place is in, by its name in the object.
    pub function: String,
}

/// The line that made the code `offset` bytes into `function`, from an object's DWARF. `None`
/// when it has none for that place.
pub fn dwarf_line(object: &[u8], function: &str, offset: u64) -> Option<SourceLine> {
    use object::{Object, ObjectSection, ObjectSymbol, RelocationTarget};
    let file = object::File::parse(object).ok()?;
    let little = file.is_little_endian();
    // Every section of an unlinked object starts at 0: each code section is given a place of its
    // own, so an address in the line table names one of them.
    let mut base: HashMap<usize, u64> = HashMap::new();
    let mut next = 0x1000u64;
    for s in file.sections().filter(|s| s.kind() == object::SectionKind::Text) {
        base.insert(s.index().0, next);
        next = next.checked_add(s.size())?.checked_add(0x1000)? & !0xfff;
    }
    let place = |section: Option<object::SectionIndex>, address: u64, own: u64| {
        let b = section.and_then(|i| base.get(&i.0)).copied().unwrap_or(0);
        b.wrapping_add(address.wrapping_sub(own))
    };
    let address_of = |i: object::SectionIndex| file.section_by_index(i).map(|s| s.address()).unwrap_or(0);
    let symbol = file.symbols().find(|s| s.is_definition() && s.name() == Ok(function))?;
    let section = symbol.section_index()?;
    // A Thumb function's symbol carries the low bit.
    let thumb = u64::from(file.architecture() == object::Architecture::Arm);
    let wanted = place(Some(section), symbol.address() & !thumb, address_of(section)).checked_add(offset)?;
    let mut data: HashMap<&'static str, Vec<u8>> = HashMap::new();
    for id in [
        gimli::SectionId::DebugLine,
        gimli::SectionId::DebugInfo,
        gimli::SectionId::DebugAbbrev,
        gimli::SectionId::DebugStr,
        gimli::SectionId::DebugLineStr,
        gimli::SectionId::DebugStrOffsets,
        gimli::SectionId::DebugAddr,
    ] {
        let Some(s) = file.section_by_name(id.name()) else { continue };
        let mut bytes = s.uncompressed_data().ok()?.into_owned();
        for (at, r) in s.relocations() {
            let width = usize::from(r.size() / 8);
            if r.kind() != object::RelocationKind::Absolute || !(width == 4 || width == 8) {
                continue;
            }
            let Some(field) = usize::try_from(at).ok().and_then(|at| bytes.get_mut(at..at.checked_add(width)?)) else { continue };
            let held =
                if little { field.iter().rev().fold(0u64, |v, b| v << 8 | u64::from(*b)) } else { field.iter().fold(0u64, |v, b| v << 8 | u64::from(*b)) };
            let (section, address) = match r.target() {
                RelocationTarget::Symbol(i) => match file.symbol_by_index(i) {
                    Ok(s) => (s.section_index(), s.address()),
                    Err(_) => continue,
                },
                RelocationTarget::Section(i) => (Some(i), address_of(i)),
                _ => continue,
            };
            let v = place(section, address, section.map_or(0, address_of)).wrapping_add(r.addend() as u64).wrapping_add(if r.has_implicit_addend() {
                held
            } else {
                0
            });
            let v = v.to_le_bytes();
            for (k, b) in field.iter_mut().enumerate() {
                *b = v[if little { k } else { width - 1 - k }];
            }
        }
        data.insert(id.name(), bytes);
    }
    let endian = if little { gimli::RunTimeEndian::Little } else { gimli::RunTimeEndian::Big };
    let load = |id: gimli::SectionId| -> Result<_, gimli::Error> { Ok(gimli::EndianSlice::new(data.get(id.name()).map_or(&[][..], Vec::as_slice), endian)) };
    let dwarf = gimli::Dwarf::load(load).ok()?;
    let mut units = dwarf.units();
    while let Ok(Some(header)) = units.next() {
        let Ok(unit) = dwarf.unit(header) else { continue };
        let Some(program) = unit.line_program.clone() else { continue };
        let mut rows = program.rows();
        let mut last: Option<(u64, u64, Option<String>)> = None;
        while let Ok(Some((header, row))) = rows.next_row() {
            if let Some((from, line, file)) = &last
                && *from <= wanted
                && wanted < row.address()
                && *line > 0
            {
                return Some(SourceLine { file: file.clone(), line: *line, function: function.to_string() });
            }
            last = (!row.end_sequence()).then(|| {
                let name = row.file(header).and_then(|f| dwarf.attr_string(&unit, f.path_name()).ok()).map(|n| n.to_string_lossy().into_owned());
                (row.address(), row.line().map_or(0, |l| l.get()), name)
            });
        }
    }
    None
}

/// The line that made the code `offset` bytes into `function`, from a listing Microsoft's
/// compiler wrote with `/FAsc`: a line of source (`; 7    : …`) comes before the code it made,
/// each instruction with its place and bytes. `None` when the listing has no such place.
pub fn msvc_listing_line(listing: &str, function: &str, offset: u64) -> Option<SourceLine> {
    let mut file: Option<String> = None;
    let mut inside = false;
    // The function's first place: a listing counts from its section's start.
    let mut first: Option<u64> = None;
    let mut line = 0u64;
    let mut found = None;
    for l in listing.lines() {
        if let Some(f) = l.strip_prefix("; File ") {
            file = Some(f.trim().to_string());
            continue;
        }
        let mut words = l.split_whitespace();
        let (name, kind) = (words.next().unwrap_or(""), words.next().unwrap_or(""));
        if kind == "PROC" {
            inside = name == function;
            continue;
        }
        if !inside {
            continue;
        }
        if kind == "ENDP" {
            break;
        }
        if let Some((n, _)) = l.strip_prefix("; ").and_then(|r| r.split_once(':'))
            && let Ok(n) = n.trim().parse::<u64>()
        {
            line = n;
            continue;
        }
        // `  00012\te8 00 00 00 00\t call\t _g`
        let is_hex = |s: &str| s.bytes().all(|b| b.is_ascii_hexdigit());
        if !l.starts_with([' ', '\t']) || name.len() < 5 || !is_hex(name) || kind.len() != 2 || !is_hex(kind) {
            continue;
        }
        let Ok(at) = u64::from_str_radix(name, 16) else { continue };
        let first = *first.get_or_insert(at);
        if at.checked_sub(first)? > offset {
            break;
        }
        found = (line > 0).then(|| SourceLine { file: file.clone(), line, function: function.to_string() });
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    const LISTING: &str = "; File c:\\p\\h.h\n_h\tPROC NEAR\t\t; COMDAT\n\n; 4    : \treturn q;\n\n  00000\tc3\t\t ret\t 0\n_h\tENDP\n; File c:\\p\\t.c\n_f\tPROC NEAR\n\n; 4    : {\n\n  00010\t53\t\t push\t ebx\n\n; 5    : \tint i;\n; 6    : \tfor (;;) {\n\n  00011\t8b 5c 24 08\t mov\t ebx, DWORD PTR _a$[esp]\n  00015\te8 00 00 00 00\t call\t _g\n$L544:\n\n; 10   : }\n\n  0001a\tc3\t\t ret\t 0\n_f\tENDP\n";

    /// Each place in a function is given the last line of source listed before it, counted from
    /// the function's own start; a function the listing hasn't has none.
    #[test]
    fn a_listing_gives_each_places_line() {
        let at = |f: &str, o: u64| msvc_listing_line(LISTING, f, o).map(|s| (s.line, s.file.unwrap_or_default()));
        assert_eq!(at("_f", 0), Some((4, "c:\\p\\t.c".into())));
        assert_eq!(at("_f", 5).map(|s| s.0), Some(6));
        assert_eq!(at("_f", 10).map(|s| s.0), Some(10));
        assert_eq!(at("_h", 0), Some((4, "c:\\p\\h.h".into())));
        assert_eq!(at("_nothing", 0), None);
    }

    /// Bytes that aren't an object, and one without DWARF, give nothing.
    #[test]
    fn no_line_table_gives_nothing() {
        assert_eq!(dwarf_line(b"not an object", "f", 0), None);
    }

    /// An object's own line table, its addresses still to be linked: the second of two functions
    /// is found by its symbol, not by its section's start.
    #[test]
    fn an_unlinked_objects_line_table_names_the_functions_own_line() {
        use gimli::write::{Address, AttributeValue, DwarfUnit, EndianVec, LineProgram, LineString, RelocateWriter, Relocation, RelocationTarget, Sections};
        use object::write as w;
        #[derive(Clone)]
        struct Section {
            data: EndianVec<gimli::LittleEndian>,
            relocations: Vec<Relocation>,
        }
        impl RelocateWriter for Section {
            type Writer = EndianVec<gimli::LittleEndian>;
            fn writer(&self) -> &Self::Writer {
                &self.data
            }
            fn writer_mut(&mut self) -> &mut Self::Writer {
                &mut self.data
            }
            fn relocate(&mut self, r: Relocation) {
                self.relocations.push(r);
            }
        }
        let encoding = gimli::Encoding { format: gimli::Format::Dwarf32, version: 4, address_size: 8 };
        let mut dwarf = DwarfUnit::new(encoding);
        let mut lines =
            LineProgram::new(encoding, gimli::LineEncoding::default(), LineString::String(b"/p".to_vec()), None, LineString::String(b"t.c".to_vec()), None);
        let dir = lines.default_directory();
        let t = lines.add_file(LineString::String(b"t.c".to_vec()), dir, None);
        for (symbol, from) in [(0usize, 10u64), (1, 20)] {
            lines.begin_sequence(Some(Address::Symbol { symbol, addend: 0 }));
            for k in 0..3 {
                lines.row().file = t;
                lines.row().address_offset = k * 4;
                lines.row().line = from + k;
                lines.generate_row();
            }
            lines.end_sequence(12);
        }
        dwarf.unit.line_program = lines;
        let root = dwarf.unit.root();
        dwarf.unit.get_mut(root).set(gimli::DW_AT_name, AttributeValue::String(b"t.c".to_vec()));
        let mut sections = Sections::new(Section { data: EndianVec::new(gimli::LittleEndian), relocations: Vec::new() });
        dwarf.write(&mut sections).unwrap();
        let mut obj = w::Object::new(object::BinaryFormat::Elf, object::Architecture::X86_64, object::Endianness::Little);
        let functions: Vec<w::SymbolId> = ["f", "g"]
            .iter()
            .map(|name| {
                let s = obj.add_subsection(w::StandardSection::Text, name.as_bytes());
                let id = obj.add_symbol(w::Symbol {
                    name: name.as_bytes().to_vec(),
                    value: 0,
                    size: 12,
                    kind: object::SymbolKind::Text,
                    scope: object::SymbolScope::Linkage,
                    weak: false,
                    section: w::SymbolSection::Undefined,
                    flags: object::SymbolFlags::None,
                });
                obj.add_symbol_data(id, s, &[0x90; 12], 1);
                id
            })
            .collect();
        let mut placed = Vec::new();
        sections
            .for_each(|id, s| -> Result<(), gimli::write::Error> {
                let at = obj.add_section(Vec::new(), id.name().as_bytes().to_vec(), object::SectionKind::Debug);
                obj.append_section_data(at, s.data.slice(), 1);
                placed.push((id, at, s.relocations.clone()));
                Ok(())
            })
            .unwrap();
        for (_, at, relocations) in &placed {
            for r in relocations {
                let symbol = match r.target {
                    RelocationTarget::Symbol(i) => functions[i],
                    RelocationTarget::Section(id) => {
                        let s = placed.iter().find(|(x, _, _)| *x == id).unwrap().1;
                        obj.section_symbol(s)
                    }
                };
                obj.add_relocation(
                    *at,
                    w::Relocation {
                        offset: r.offset as u64,
                        symbol,
                        addend: r.addend,
                        flags: object::RelocationFlags::Generic {
                            kind: object::RelocationKind::Absolute,
                            encoding: object::RelocationEncoding::Generic,
                            size: r.size * 8,
                        },
                    },
                )
                .unwrap();
            }
        }
        let bytes = obj.write().unwrap();
        let at = |f: &str, o: u64| dwarf_line(&bytes, f, o).map(|s| s.line);
        assert_eq!((at("f", 0), at("f", 5), at("g", 0), at("g", 9)), (Some(10), Some(11), Some(20), Some(22)));
        assert_eq!(dwarf_line(&bytes, "g", 0).and_then(|s| s.file).as_deref(), Some("t.c"));
        assert_eq!((at("g", 12), at("nothing", 0)), (None, None));
    }
}

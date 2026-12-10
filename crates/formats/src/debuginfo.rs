//! A program's types from its debug information: DWARF (in ELF, Mach-O and MinGW PE files) and
//! Microsoft PDB (the file an MSVC-built program names in its CodeView record). Each named struct,
//! class, union, enum and typedef comes back with its size and, for aggregates, each field's
//! offset, type and size (bitfields included), for enums each value, for typedefs what they name.
//!
//! The xv6 builder spent hours reading struct layouts out of `readelf --debug-dump=info` with
//! hand-written parsers: names behind `DW_AT_specification`, strings in `.debug_str`, offsets as
//! location expressions. Everything here is bounded: entries indexed, types kept, members per
//! type and the depth of a type name.

use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};

/// The most debug entries indexed from DWARF; past it the rest are left out (and said so).
pub const MAX_ENTRIES: usize = 4_000_000;
/// The most structs, classes, unions and enums kept (a large Rust or C++ program's PDB holds over
/// 100,000, most of them generic instances).
pub const MAX_TYPES: usize = 250_000;
/// The most typedefs kept, on top of [`MAX_TYPES`], so aggregates can't crowd them out.
pub const MAX_TYPEDEFS: usize = 100_000;
/// The most members (or enum values) kept for one type.
pub const MAX_MEMBERS: usize = 4_096;
/// How deep a type's name is followed (pointer to array of const typedef…).
const NAME_DEPTH: usize = 12;
/// The longest name kept.
const MAX_NAME: usize = 512;

/// The types a program's debug information describes.
#[derive(Debug, Clone, Default, Serialize)]
pub struct DebugTypes {
    /// `DWARF` or `PDB`.
    pub format: &'static str,
    pub types: Vec<TypeDef>,
    /// A limit was reached: some types or entries were left out.
    pub truncated: bool,
    /// Named types seen more than once with the same layout (in several compile units), kept once.
    pub duplicates: usize,
}

/// One named type.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TypeDef {
    pub name: String,
    /// struct, class, union, enum or typedef.
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<Member>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub enumerators: Vec<Enumerator>,
    /// What a typedef names, or an enum's underlying type.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// The members were cut at [`MAX_MEMBERS`].
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub members_truncated: bool,
}

/// A field of a struct, class or union (a base class is a member named `<base>`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Member {
    pub name: String,
    /// Bytes from the start of the type.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    #[serde(rename = "type")]
    pub type_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// A bitfield's first bit, counted from the start of the type (DWARF) or of its storage unit at
    /// `offset` (PDB).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bit_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bit_size: Option<u64>,
}

/// A value of an enum.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Enumerator {
    pub name: String,
    pub value: Value,
}

fn cut(s: &str) -> String {
    s.chars().take(MAX_NAME).collect()
}

/// Keep `t` unless an identical one is already kept; returns whether it was new.
fn keep(types: &mut Vec<TypeDef>, seen: &mut HashSet<(String, &'static str, Option<u64>, usize)>, t: TypeDef, out: &mut DebugTypes) {
    let limit = if t.kind == "typedef" { MAX_TYPES + MAX_TYPEDEFS } else { MAX_TYPES };
    let key = (t.name.clone(), t.kind, t.size, t.members.len() + t.enumerators.len());
    if !seen.insert(key) {
        out.duplicates += 1;
        return;
    }
    if types.len() >= limit {
        out.truncated = true;
        return;
    }
    types.push(t);
}

// ------------------------------------------------------------------------------------------------
// DWARF

/// One debug entry, as much as naming and laying out types needs.
#[derive(Debug, Default, Clone)]
struct Node {
    tag: u16,
    name: Option<String>,
    /// Enclosing namespaces and types, `a::b`.
    scope: Option<String>,
    byte_size: Option<u64>,
    typ: Option<usize>,
    spec: Option<usize>,
    declaration: bool,
    member_offset: Option<u64>,
    bit_size: Option<u64>,
    data_bit_offset: Option<u64>,
    /// DWARF 2/3 `DW_AT_bit_offset` (from the most significant bit of the storage unit).
    old_bit_offset: Option<u64>,
    const_value: Option<Value>,
    count: Option<u64>,
    upper_bound: Option<u64>,
    address_size: u8,
    children: Vec<usize>,
}

/// Whether `bytes` (an ELF, Mach-O or PE file) carries DWARF type information.
pub fn has_dwarf(bytes: &[u8]) -> bool {
    use object::{Object, ObjectSection};
    object::File::parse(bytes).ok().and_then(|f| f.section_by_name(".debug_info").map(|s| s.size() > 0)).unwrap_or(false)
}

/// The named types in a program's DWARF.
pub fn dwarf_types(bytes: &[u8]) -> Result<DebugTypes, String> {
    use object::{Object, ObjectSection};
    let file = object::File::parse(bytes).map_err(|e| format!("not an object file this reader knows: {e}"))?;
    let endian = if file.is_little_endian() { gimli::RunTimeEndian::Little } else { gimli::RunTimeEndian::Big };
    let mut compressed = false;
    let load = |id: gimli::SectionId| -> Result<gimli::EndianSlice<'_, gimli::RunTimeEndian>, gimli::Error> {
        let data = match file.section_by_name(id.name()) {
            Some(s) => match s.compressed_file_range() {
                Ok(r) if r.format == object::CompressionFormat::None => s.data().unwrap_or(&[]),
                _ => &[],
            },
            None => &[],
        };
        Ok(gimli::EndianSlice::new(data, endian))
    };
    if let Some(s) = file.section_by_name(".debug_info")
        && s.compressed_file_range().is_ok_and(|r| r.format != object::CompressionFormat::None)
    {
        compressed = true;
    }
    if compressed {
        return Err("its DWARF is compressed (SHF_COMPRESSED), which this reader doesn't unpack yet".into());
    }
    let dwarf = gimli::Dwarf::load(load).map_err(|e| format!("its DWARF can't be read: {e}"))?;
    let mut nodes: HashMap<usize, Node> = HashMap::new();
    let mut truncated = false;
    let mut units = dwarf.units();
    'units: while let Ok(Some(header)) = units.next() {
        let Ok(unit) = dwarf.unit(header) else { continue };
        let address_size = unit.header.address_size();
        let mut cursor = unit.entries();
        // (depth, global offset, scope name for children)
        let mut stack: Vec<(isize, usize, Option<String>)> = Vec::new();
        while let Ok(Some(entry)) = cursor.next_dfs() {
            if nodes.len() >= MAX_ENTRIES {
                truncated = true;
                break 'units;
            }
            let depth = entry.depth();
            while stack.last().is_some_and(|(d, _, _)| *d >= depth) {
                stack.pop();
            }
            let Some(off) = entry.offset().to_debug_info_offset(&unit.header).map(|o| o.0) else { continue };
            let global = |v: gimli::AttributeValue<_>| -> Option<usize> {
                match v {
                    gimli::AttributeValue::UnitRef(r) => r.to_debug_info_offset(&unit.header).map(|o| o.0),
                    gimli::AttributeValue::DebugInfoRef(o) => Some(o.0),
                    _ => None,
                }
            };
            let tag = entry.tag().0;
            let mut n = Node { tag, address_size, ..Node::default() };
            n.name = entry.attr_value(gimli::DW_AT_name).and_then(|v| dwarf.attr_string(&unit, v).ok()).map(|s| cut(&s.to_string_lossy()));
            n.byte_size = entry.attr_value(gimli::DW_AT_byte_size).and_then(|v| v.udata_value());
            n.typ = entry.attr_value(gimli::DW_AT_type).and_then(global);
            n.spec = entry.attr_value(gimli::DW_AT_specification).or_else(|| entry.attr_value(gimli::DW_AT_abstract_origin)).and_then(global);
            n.declaration = matches!(entry.attr_value(gimli::DW_AT_declaration), Some(gimli::AttributeValue::Flag(true)));
            n.member_offset = entry.attr_value(gimli::DW_AT_data_member_location).and_then(|v| match v {
                gimli::AttributeValue::Exprloc(e) => location_offset(e, unit.encoding()),
                other => other.udata_value(),
            });
            n.bit_size = entry.attr_value(gimli::DW_AT_bit_size).and_then(|v| v.udata_value());
            n.data_bit_offset = entry.attr_value(gimli::DW_AT_data_bit_offset).and_then(|v| v.udata_value());
            n.old_bit_offset = entry.attr_value(gimli::DW_AT_bit_offset).and_then(|v| v.udata_value());
            n.const_value = entry.attr_value(gimli::DW_AT_const_value).and_then(|v| match v {
                gimli::AttributeValue::Sdata(s) => Some(Value::from(s)),
                gimli::AttributeValue::Udata(u) => Some(Value::from(u)),
                other => other.sdata_value().map(Value::from).or_else(|| other.udata_value().map(Value::from)),
            });
            n.count = entry.attr_value(gimli::DW_AT_count).and_then(|v| v.udata_value());
            n.upper_bound = entry.attr_value(gimli::DW_AT_upper_bound).and_then(|v| v.udata_value());
            n.scope = stack.last().and_then(|(_, _, s)| s.clone());
            if let Some((_, parent, _)) = stack.last()
                && let Some(p) = nodes.get_mut(parent)
                && p.children.len() < MAX_MEMBERS
            {
                p.children.push(off);
            }
            // Names in a namespace or inside a type are qualified by it (Rust and C++ types).
            let child_scope = match tag {
                t if t == gimli::DW_TAG_namespace.0
                    || t == gimli::DW_TAG_structure_type.0
                    || t == gimli::DW_TAG_class_type.0
                    || t == gimli::DW_TAG_union_type.0 =>
                {
                    match (&n.scope, &n.name) {
                        (Some(s), Some(name)) => Some(format!("{s}::{name}")),
                        (None, Some(name)) => Some(name.clone()),
                        (s, None) => s.clone(),
                    }
                }
                _ => n.scope.clone(),
            };
            if entry.has_children() {
                stack.push((depth, off, child_scope));
            }
            nodes.insert(off, n);
        }
    }
    let mut out = DebugTypes { format: "DWARF", truncated, ..DebugTypes::default() };
    let mut types = Vec::new();
    let mut seen = HashSet::new();
    let mut offsets: Vec<usize> = nodes.keys().copied().collect();
    offsets.sort_unstable();
    let names = Names { nodes: &nodes };
    for off in offsets {
        let Some(n) = nodes.get(&off) else { continue };
        let kind = match n.tag {
            t if t == gimli::DW_TAG_structure_type.0 => "struct",
            t if t == gimli::DW_TAG_class_type.0 => "class",
            t if t == gimli::DW_TAG_union_type.0 => "union",
            t if t == gimli::DW_TAG_enumeration_type.0 => "enum",
            t if t == gimli::DW_TAG_typedef.0 => "typedef",
            _ => continue,
        };
        if n.declaration {
            continue;
        }
        let Some(name) = names.qualified(off) else { continue };
        let mut t = TypeDef { name, kind, size: names.size(off, 0), members: Vec::new(), enumerators: Vec::new(), target: None, members_truncated: false };
        match kind {
            "typedef" => t.target = n.typ.map(|ty| names.name(ty, 0)).or_else(|| Some("void".into())),
            "enum" => {
                t.target = n.typ.map(|ty| names.name(ty, 0));
                for c in &n.children {
                    if let Some(e) = nodes.get(c).filter(|e| e.tag == gimli::DW_TAG_enumerator.0) {
                        t.enumerators.push(Enumerator { name: e.name.clone().unwrap_or_default(), value: e.const_value.clone().unwrap_or(Value::Null) });
                    }
                }
            }
            _ => {
                for c in &n.children {
                    let Some(m) = nodes.get(c) else { continue };
                    let base = m.tag == gimli::DW_TAG_inheritance.0;
                    if m.tag != gimli::DW_TAG_member.0 && !base {
                        continue;
                    }
                    // A union's members all start at 0; a static member has no location.
                    let offset = m.member_offset.or(m.data_bit_offset.map(|b| b / 8)).or((kind == "union").then_some(0));
                    let bit_offset = m.data_bit_offset.or_else(|| {
                        // DWARF 2/3: bits from the top of a storage unit of byte_size bytes.
                        let (storage, from_top, bits) = (m.byte_size?, m.old_bit_offset?, m.bit_size?);
                        Some(m.member_offset.unwrap_or(0) * 8 + (storage * 8).checked_sub(from_top + bits)?)
                    });
                    t.members.push(Member {
                        name: if base { "<base>".into() } else { m.name.clone().unwrap_or_else(|| "<anonymous>".into()) },
                        offset,
                        type_name: m.typ.map(|ty| names.name(ty, 0)).unwrap_or_else(|| "?".into()),
                        size: m.typ.and_then(|ty| names.size(ty, 0)),
                        bit_offset: m.bit_size.and(bit_offset),
                        bit_size: m.bit_size,
                    });
                }
            }
        }
        t.members_truncated = n.children.len() >= MAX_MEMBERS;
        keep(&mut types, &mut seen, t, &mut out);
    }
    out.types = types;
    Ok(out)
}

/// A member location given as an expression: `DW_OP_plus_uconst n` (or a constant), the forms
/// compilers use for a fixed offset.
/// The `DW_AT_producer` of up to `max_units` compile units (each unit's root entry): the
/// compiler and version that built each one. Empty when there is no DWARF.
pub fn dwarf_producers(bytes: &[u8], max_units: usize) -> Vec<String> {
    use object::{Object, ObjectSection};
    let Ok(file) = object::File::parse(bytes) else { return Vec::new() };
    let endian = if file.is_little_endian() { gimli::RunTimeEndian::Little } else { gimli::RunTimeEndian::Big };
    let load = |id: gimli::SectionId| -> Result<gimli::EndianSlice<'_, gimli::RunTimeEndian>, gimli::Error> {
        let data = match file.section_by_name(id.name()) {
            Some(s) => match s.compressed_file_range() {
                Ok(r) if r.format == object::CompressionFormat::None => s.data().unwrap_or(&[]),
                _ => &[],
            },
            None => &[],
        };
        Ok(gimli::EndianSlice::new(data, endian))
    };
    let Ok(dwarf) = gimli::Dwarf::load(load) else { return Vec::new() };
    let mut out = Vec::new();
    let mut units = dwarf.units();
    while out.len() < max_units {
        let Ok(Some(header)) = units.next() else { break };
        let Ok(unit) = dwarf.unit(header) else { continue };
        let mut cursor = unit.entries();
        let Ok(Some(root)) = cursor.next_dfs() else { continue };
        if let Some(p) = root.attr_value(gimli::DW_AT_producer).and_then(|v| dwarf.attr_string(&unit, v).ok()) {
            out.push(cut(&p.to_string_lossy()));
        }
    }
    out
}

fn location_offset<R: gimli::Reader>(e: gimli::Expression<R>, encoding: gimli::Encoding) -> Option<u64> {
    let mut ops = e.operations(encoding);
    let mut found = None;
    for _ in 0..8 {
        match ops.next().ok()? {
            Some(gimli::Operation::PlusConstant { value }) | Some(gimli::Operation::UnsignedConstant { value }) => found = Some(value),
            Some(gimli::Operation::SignedConstant { value }) => found = u64::try_from(value).ok(),
            Some(_) => return None,
            None => break,
        }
    }
    found
}

/// Type names and sizes from the indexed entries.
struct Names<'a> {
    nodes: &'a HashMap<usize, Node>,
}

impl Names<'_> {
    /// An entry's own name, or the one its specification gives.
    fn own(&self, off: usize) -> Option<&Node> {
        let n = self.nodes.get(&off)?;
        if n.name.is_some() {
            return Some(n);
        }
        let s = self.nodes.get(&n.spec?)?;
        s.name.as_ref().map(|_| s)
    }

    /// The name a type is listed under: its scope and name.
    fn qualified(&self, off: usize) -> Option<String> {
        let n = self.own(off)?;
        let name = n.name.clone()?;
        Some(match &n.scope {
            Some(s) => cut(&format!("{s}::{name}")),
            None => name,
        })
    }

    /// The name of the type at `off`, as a C-like declaration: `struct proc *`, `char[16]`.
    fn name(&self, off: usize, depth: usize) -> String {
        if depth > NAME_DEPTH {
            return "…".into();
        }
        let Some(n) = self.nodes.get(&off) else { return "?".into() };
        let inner = |me: &Self| n.typ.map(|t| me.name(t, depth + 1));
        let s = match n.tag {
            t if t == gimli::DW_TAG_pointer_type.0 => format!("{} *", inner(self).unwrap_or_else(|| "void".into())),
            t if t == gimli::DW_TAG_reference_type.0 => format!("{} &", inner(self).unwrap_or_else(|| "void".into())),
            t if t == gimli::DW_TAG_rvalue_reference_type.0 => format!("{} &&", inner(self).unwrap_or_else(|| "void".into())),
            t if t == gimli::DW_TAG_const_type.0 => format!("const {}", inner(self).unwrap_or_else(|| "void".into())),
            t if t == gimli::DW_TAG_volatile_type.0 => format!("volatile {}", inner(self).unwrap_or_else(|| "void".into())),
            t if t == gimli::DW_TAG_restrict_type.0 || t == gimli::DW_TAG_atomic_type.0 => inner(self).unwrap_or_else(|| "void".into()),
            t if t == gimli::DW_TAG_array_type.0 => {
                let mut s = inner(self).unwrap_or_else(|| "?".into());
                for c in &n.children {
                    if let Some(r) = self.nodes.get(c).filter(|r| r.tag == gimli::DW_TAG_subrange_type.0) {
                        match r.count.or(r.upper_bound.and_then(|u| u.checked_add(1))) {
                            Some(k) => s.push_str(&format!("[{k}]")),
                            None => s.push_str("[]"),
                        }
                    }
                }
                s
            }
            t if t == gimli::DW_TAG_subroutine_type.0 => format!("fn(…) -> {}", inner(self).unwrap_or_else(|| "void".into())),
            t => {
                let prefix = match t {
                    t if t == gimli::DW_TAG_structure_type.0 => "struct ",
                    t if t == gimli::DW_TAG_class_type.0 => "class ",
                    t if t == gimli::DW_TAG_union_type.0 => "union ",
                    t if t == gimli::DW_TAG_enumeration_type.0 => "enum ",
                    _ => "",
                };
                match self.qualified(off) {
                    Some(name) => format!("{prefix}{name}"),
                    None if prefix.is_empty() => "?".into(),
                    None => format!("{prefix}<anonymous>"),
                }
            }
        };
        cut(&s)
    }

    /// The size of the type at `off`, in bytes.
    fn size(&self, off: usize, depth: usize) -> Option<u64> {
        if depth > NAME_DEPTH {
            return None;
        }
        let n = self.nodes.get(&off)?;
        if let Some(s) = n.byte_size {
            return Some(s);
        }
        match n.tag {
            t if t == gimli::DW_TAG_pointer_type.0 || t == gimli::DW_TAG_reference_type.0 || t == gimli::DW_TAG_rvalue_reference_type.0 => {
                Some(u64::from(n.address_size))
            }
            t if t == gimli::DW_TAG_array_type.0 => {
                let mut total = self.size(n.typ?, depth + 1)?;
                for c in &n.children {
                    if let Some(r) = self.nodes.get(c).filter(|r| r.tag == gimli::DW_TAG_subrange_type.0) {
                        total = total.checked_mul(r.count.or(r.upper_bound.and_then(|u| u.checked_add(1)))?)?;
                    }
                }
                Some(total)
            }
            _ => match n.spec.and_then(|s| self.nodes.get(&s)).and_then(|s| s.byte_size) {
                Some(s) => Some(s),
                None => self.size(n.typ?, depth + 1),
            },
        }
    }
}

// ------------------------------------------------------------------------------------------------
// PDB

/// The PDB an MSVC-built PE names in its CodeView debug record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PdbReference {
    /// The path the linker wrote (often on the build machine).
    pub path: String,
    /// The GUID, in the usual `XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX` form; for an older `NB10`
    /// record (MSVC 6 and before), its 32-bit signature as eight hex digits.
    pub guid: String,
    pub age: u32,
}

/// The PDB `bytes` (a PE) was linked with, when it names one.
pub fn pdb_reference(bytes: &[u8]) -> Option<PdbReference> {
    use object::Object;
    let file = object::File::parse(bytes).ok()?;
    let Some(cv) = file.pdb_info().ok()? else { return nb10_reference(bytes) };
    let g = cv.guid();
    // The CodeView GUID is stored as a little-endian u32, two little-endian u16s, then 8 bytes.
    let guid = format!(
        "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{}",
        u32::from_le_bytes([g[0], g[1], g[2], g[3]]),
        u16::from_le_bytes([g[4], g[5]]),
        u16::from_le_bytes([g[6], g[7]]),
        g[8],
        g[9],
        g[10..16].iter().map(|b| format!("{b:02X}")).collect::<String>()
    );
    Some(PdbReference { path: String::from_utf8_lossy(cv.path()).into_owned(), guid, age: cv.age() })
}

/// The `NB10` CodeView record older linkers wrote: the PDB's signature, age and path.
fn nb10_reference(bytes: &[u8]) -> Option<PdbReference> {
    let h = crate::pe::headers(bytes).ok()?;
    let (rva, size) = h.dir(6)?;
    let at = h.rva_to_offset(rva)?;
    let u32_at = |o: usize| -> Option<u32> { Some(u32::from_le_bytes(bytes.get(o..o.checked_add(4)?)?.try_into().ok()?)) };
    // Each debug directory entry is 28 bytes: its type at 12, the data's file offset at 24.
    for i in 0..(size as usize / 28).min(64) {
        let e = at + i * 28;
        if u32_at(e + 12)? != 2 {
            continue;
        }
        let data = u32_at(e + 24)? as usize;
        if bytes.get(data..data.checked_add(4)?)? != b"NB10" {
            continue;
        }
        let (signature, age) = (u32_at(data + 8)?, u32_at(data + 12)?);
        let name = bytes.get(data + 16..)?;
        let name = &name[..name.iter().position(|&c| c == 0).unwrap_or(name.len()).min(1024)];
        return Some(PdbReference { path: String::from_utf8_lossy(name).into_owned(), guid: format!("{signature:08X}"), age });
    }
    None
}

/// What a PDB says it is, to match against the program's [`PdbReference`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PdbIdentity {
    pub guid: String,
    pub age: u32,
}

/// The named types in a PDB, and its identity.
pub fn pdb_types(bytes: &[u8]) -> Result<(DebugTypes, PdbIdentity), String> {
    use pdb::FallibleIterator;
    let mut file = pdb::PDB::open(std::io::Cursor::new(bytes)).map_err(|e| format!("not a PDB this reader knows: {e}"))?;
    let info = file.pdb_information().map_err(|e| format!("its header can't be read: {e}"))?;
    let identity = PdbIdentity { guid: info.guid.to_string().to_uppercase(), age: info.age };
    let tpi = file.type_information().map_err(|e| format!("its type stream can't be read: {e}"))?;
    let mut finder = tpi.finder();
    let mut iter = tpi.iter();
    let mut wanted = Vec::new();
    let mut out = DebugTypes { format: "PDB", ..DebugTypes::default() };
    while let Ok(Some(item)) = iter.next() {
        finder.update(&iter);
        // Only full definitions of named aggregates and enums are listed; pointers, field lists,
        // modifiers and forward references (most records in a large PDB) are only looked up.
        let listed = match item.parse() {
            Ok(pdb::TypeData::Class(c)) => !c.properties.forward_reference(),
            Ok(pdb::TypeData::Union(u)) => !u.properties.forward_reference(),
            Ok(pdb::TypeData::Enumeration(e)) => !e.properties.forward_reference(),
            _ => false,
        };
        if !listed {
            continue;
        }
        if wanted.len() < MAX_TYPES * 2 {
            wanted.push(item.index());
        } else {
            out.truncated = true;
        }
    }
    let pdb_names = PdbNames { finder: &finder };
    let mut types = Vec::new();
    let mut seen = HashSet::new();
    // Typedefs are symbols (S_UDT), not types: what each names, by its index.
    let mut udts: BTreeMap<String, pdb::TypeIndex> = BTreeMap::new();
    if let Ok(symbols) = file.global_symbols() {
        let mut it = symbols.iter();
        while let Ok(Some(sym)) = it.next() {
            if udts.len() >= MAX_TYPEDEFS {
                break;
            }
            if let Ok(pdb::SymbolData::UserDefinedType(u)) = sym.parse() {
                udts.insert(cut(&u.name.to_string()), u.type_index);
            }
        }
    }
    for index in wanted {
        let Ok(item) = finder.find(index) else { continue };
        let Ok(data) = item.parse() else { continue };
        let t = match data {
            pdb::TypeData::Class(c) if !c.properties.forward_reference() => {
                let kind = match c.kind {
                    pdb::ClassKind::Class => "class",
                    pdb::ClassKind::Struct | pdb::ClassKind::Interface => "struct",
                };
                let (members, truncated) = c.fields.map(|f| pdb_names.members(f)).unwrap_or_default();
                TypeDef {
                    name: cut(&c.name.to_string()),
                    kind,
                    size: Some(c.size),
                    members,
                    enumerators: Vec::new(),
                    target: None,
                    members_truncated: truncated,
                }
            }
            pdb::TypeData::Union(u) if !u.properties.forward_reference() => {
                let (members, truncated) = pdb_names.members(u.fields);
                TypeDef {
                    name: cut(&u.name.to_string()),
                    kind: "union",
                    size: Some(u.size),
                    members,
                    enumerators: Vec::new(),
                    target: None,
                    members_truncated: truncated,
                }
            }
            pdb::TypeData::Enumeration(e) if !e.properties.forward_reference() => {
                let (enumerators, truncated) = pdb_names.enumerators(e.fields);
                TypeDef {
                    name: cut(&e.name.to_string()),
                    kind: "enum",
                    size: pdb_names.size(e.underlying_type, 0),
                    members: Vec::new(),
                    enumerators,
                    target: Some(pdb_names.name(e.underlying_type, 0)),
                    members_truncated: truncated,
                }
            }
            _ => continue,
        };
        keep(&mut types, &mut seen, t, &mut out);
    }
    let named: HashSet<String> = types.iter().map(|t| t.name.clone()).collect();
    for (name, index) in udts {
        let target = pdb_names.name(index, 0);
        // A UDT symbol for a struct's own name isn't a typedef.
        if named.contains(&name)
            && target.trim_start_matches("struct ").trim_start_matches("class ").trim_start_matches("union ").trim_start_matches("enum ") == name
        {
            continue;
        }
        let t = TypeDef {
            name,
            kind: "typedef",
            size: pdb_names.size(index, 0),
            members: Vec::new(),
            enumerators: Vec::new(),
            target: Some(target),
            members_truncated: false,
        };
        keep(&mut types, &mut seen, t, &mut out);
    }
    out.types = types;
    Ok((out, identity))
}

/// A function a PDB names: where it starts (relative to the image base) and how long it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PdbFunction {
    /// The procedure's own name (`Class::Method`), else the public symbol's (decorated) name.
    pub name: String,
    pub rva: u32,
    /// 0 when only a public symbol names it.
    pub size: u32,
    /// The object file its module came from (a `.lib` for a library's); empty when only a public
    /// symbol names it.
    pub object: String,
}

/// Most functions read from one PDB.
pub const MAX_PDB_FUNCTIONS: usize = 1_000_000;

/// The functions a PDB names, and its identity: each module's procedures (with their sizes), then
/// the public symbols marked as functions at addresses no procedure covers (code linked from
/// libraries built without full debug information). The bool is true when the cap was reached.
/// `sections` (each section's RVA and whether it holds code, in the program's section order) places
/// the symbols of an older, version 2.00 PDB, which has no address map of its own.
pub fn pdb_functions(bytes: &[u8], sections: &[(u32, bool)]) -> Result<(Vec<PdbFunction>, PdbIdentity, bool), String> {
    use pdb::FallibleIterator;
    if crate::pdb_small::is_small(bytes) {
        return crate::pdb_small::functions(bytes, sections);
    }
    let mut file = pdb::PDB::open(std::io::Cursor::new(bytes)).map_err(|e| format!("not a PDB this reader knows: {e}"))?;
    let info = file.pdb_information().map_err(|e| format!("its header can't be read: {e}"))?;
    let identity = PdbIdentity { guid: info.guid.to_string().to_uppercase(), age: info.age };
    let map = file.address_map().map_err(|e| format!("its section map can't be read: {e}"))?;
    let mut out: BTreeMap<u32, PdbFunction> = BTreeMap::new();
    let mut capped = false;
    let dbi = file.debug_information().map_err(|e| format!("its module list can't be read: {e}"))?;
    let mut modules = dbi.modules().map_err(|e| format!("its module list can't be read: {e}"))?;
    'modules: while let Ok(Some(module)) = modules.next() {
        let object = module.object_file_name().to_string();
        let Ok(Some(mi)) = file.module_info(&module) else { continue };
        let Ok(mut symbols) = mi.symbols() else { continue };
        while let Ok(Some(sym)) = symbols.next() {
            if let Ok(pdb::SymbolData::Procedure(p)) = sym.parse()
                && let Some(rva) = p.offset.to_rva(&map)
            {
                if out.len() >= MAX_PDB_FUNCTIONS {
                    capped = true;
                    break 'modules;
                }
                out.entry(rva.0).or_insert_with(|| PdbFunction { name: p.name.to_string().into_owned(), rva: rva.0, size: p.len, object: object.clone() });
            }
        }
    }
    if let Ok(globals) = file.global_symbols() {
        let mut it = globals.iter();
        while let Ok(Some(sym)) = it.next() {
            if let Ok(pdb::SymbolData::Public(p)) = sym.parse()
                && (p.function || p.code)
                && let Some(rva) = p.offset.to_rva(&map)
            {
                if out.len() >= MAX_PDB_FUNCTIONS {
                    capped = true;
                    break;
                }
                out.entry(rva.0).or_insert_with(|| PdbFunction { name: p.name.to_string().into_owned(), rva: rva.0, size: 0, object: String::new() });
            }
        }
    }
    Ok((out.into_values().collect(), identity, capped))
}

/// What a PDB records about how one of its objects was compiled: the compiler's own name and
/// version (`S_COMPILE3`), and the tool, source file and command line its build information
/// (`S_BUILDINFO`) names. Fields are `None` where the PDB records nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PdbCompiland {
    /// The object file (a `.lib` path for a library's object).
    pub object: String,
    /// The source language as the compiler names it (`C`, `Cpp`, `Masm`, `Link`, `Cvtres`).
    pub language: String,
    /// The compiler's display name (`Microsoft (R) Optimizing Compiler`).
    pub compiler: Option<String>,
    /// The back end's version, `major.minor.build` (`19.29.30139`).
    pub version: Option<String>,
    pub tool: Option<String>,
    pub source: Option<String>,
    pub command_line: Option<String>,
}

/// Most objects read from one PDB, and most ids read to resolve their command lines.
pub const MAX_COMPILANDS: usize = 100_000;
const MAX_IDS: usize = 4_000_000;

/// How each object a PDB lists was compiled, as far as the PDB records it. An older (version 2.00)
/// PDB records none of it: an error. With the PDB's identity, to check it is the program's.
pub fn pdb_compilands(bytes: &[u8]) -> Result<(Vec<PdbCompiland>, PdbIdentity), String> {
    use pdb::FallibleIterator;
    if crate::pdb_small::is_small(bytes) {
        return Err("an older (version 2.00) PDB records no build information".into());
    }
    let mut file = pdb::PDB::open(std::io::Cursor::new(bytes)).map_err(|e| format!("not a PDB this reader knows: {e}"))?;
    let info = file.pdb_information().map_err(|e| format!("its header can't be read: {e}"))?;
    let identity = PdbIdentity { guid: info.guid.to_string().to_uppercase(), age: info.age };
    let ids = file.id_information().ok();
    let mut finder = ids.as_ref().map(|i| i.finder());
    if let (Some(i), Some(f)) = (ids.as_ref(), finder.as_mut()) {
        let mut it = i.iter();
        let mut n = 0usize;
        while let Ok(Some(_)) = it.next() {
            f.update(&it);
            n += 1;
            if n >= MAX_IDS {
                break;
            }
        }
    }
    // A string id, with the substrings a long one is split into before it.
    let string_of = |index: pdb::IdIndex| -> Option<String> {
        let f = finder.as_ref()?;
        let pdb::IdData::String(s) = f.find(index).ok()?.parse().ok()? else { return None };
        let mut out = String::new();
        if let Some(list) = s.substrings
            && let Ok(pdb::IdData::StringList(l)) = f.find(list).ok()?.parse()
        {
            for t in l.substrings.iter().take(4_096) {
                if let Ok(pdb::IdData::String(part)) = f.find(pdb::IdIndex(t.0)).and_then(|i| i.parse()) {
                    out.push_str(&part.name.to_string());
                }
            }
        }
        out.push_str(&s.name.to_string());
        Some(out)
    };
    let dbi = file.debug_information().map_err(|e| format!("its module list can't be read: {e}"))?;
    let mut modules = dbi.modules().map_err(|e| format!("its module list can't be read: {e}"))?;
    let mut out = Vec::new();
    while let Ok(Some(module)) = modules.next() {
        if out.len() >= MAX_COMPILANDS {
            break;
        }
        let mut c = PdbCompiland {
            object: module.object_file_name().to_string(),
            language: String::new(),
            compiler: None,
            version: None,
            tool: None,
            source: None,
            command_line: None,
        };
        if let Ok(Some(mi)) = file.module_info(&module)
            && let Ok(mut symbols) = mi.symbols()
        {
            let mut seen = 0usize;
            while let Ok(Some(sym)) = symbols.next() {
                seen += 1;
                // Both records come first in a module's symbols.
                if seen > 64 {
                    break;
                }
                match sym.parse() {
                    Ok(pdb::SymbolData::CompileFlags(f)) => {
                        c.language = format!("{:?}", f.language);
                        c.compiler = Some(f.version_string.to_string().into_owned()).filter(|s| !s.is_empty());
                        let v = f.backend_version;
                        c.version = Some(format!("{}.{}.{}", v.major, v.minor, v.build));
                    }
                    Ok(pdb::SymbolData::BuildInfo(b)) => {
                        if let Some(f) = finder.as_ref()
                            && let Ok(pdb::IdData::BuildInfo(bi)) = f.find(b.id).and_then(|i| i.parse())
                        {
                            let arg = |k: usize| bi.arguments.get(k).copied().filter(|i| i.0 != 0).and_then(string_of).filter(|s| !s.is_empty());
                            // The order MSVC writes: working folder, tool, source, PDB, command line.
                            c.tool = arg(1);
                            c.source = arg(2);
                            c.command_line = arg(4);
                        }
                    }
                    _ => {}
                }
            }
        }
        out.push(c);
    }
    Ok((out, identity))
}

/// What a portable PDB (the .NET compilers' own format) records about the build: its identity,
/// and the compilation options the compiler wrote (`compiler-version`, `language`,
/// `language-version`, `optimization`, `define`, `checked`, `nullable`…), as given. Empty options
/// when the compiler wrote none (older compilers).
pub fn portable_pdb_options(bytes: &[u8]) -> Result<(Vec<(String, String)>, PdbIdentity), String> {
    let u16_at = |o: usize| bytes.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    let u32_at = |o: usize| bytes.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    if u32_at(0) != Some(0x424a_5342) {
        return Err("not a portable PDB (no BSJB signature)".into());
    }
    let vlen = u32_at(12).ok_or("truncated")? as usize;
    if vlen > 256 {
        return Err(format!("a version string of {vlen} bytes"));
    }
    let mut off = 16 + vlen;
    let count = u16_at(off + 2).ok_or("truncated")?;
    if count > 16 {
        return Err(format!("{count} streams"));
    }
    off += 4;
    let (mut pdb, mut blob) = (None, None);
    for _ in 0..count {
        let (at, size) = (u32_at(off).ok_or("truncated")? as usize, u32_at(off + 4).ok_or("truncated")? as usize);
        let name_bytes = bytes.get(off + 8..).ok_or("truncated")?;
        let len = name_bytes.iter().take(32).position(|&b| b == 0).ok_or("a stream name without an end")?;
        let name = &name_bytes[..len];
        let stream = bytes.get(at..at.checked_add(size).ok_or("a stream past the end")?).ok_or("a stream past the end")?;
        match name {
            b"#Pdb" => pdb = Some(stream),
            b"#Blob" => blob = Some(stream),
            _ => {}
        }
        off += 8 + ((len + 1 + 3) & !3);
    }
    let pdb = pdb.filter(|p| p.len() >= 20).ok_or("no #Pdb stream: a metadata file, not a PDB")?;
    let g = &pdb[..16];
    let guid = format!(
        "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{}",
        u32::from_le_bytes([g[0], g[1], g[2], g[3]]),
        u16::from_le_bytes([g[4], g[5]]),
        u16::from_le_bytes([g[6], g[7]]),
        g[8],
        g[9],
        g[10..16].iter().map(|b| format!("{b:02X}")).collect::<String>()
    );
    // A portable PDB's CodeView entry always says age 1.
    let identity = PdbIdentity { guid, age: 1 };
    // The options are one blob of NUL-ended key and value pairs; the heap is walked blob by blob
    // (each led by its compressed length), and the one that reads as pairs naming the compiler's
    // version is taken.
    let mut options = Vec::new();
    if let Some(heap) = blob {
        let mut at = 1usize;
        let mut walked = 0usize;
        while at < heap.len() && walked < 10_000_000 {
            walked += 1;
            let Some((len, head)) = crate::dotnet::meta::compressed_u32(heap, at) else { break };
            let start = at + head;
            let Some(b) = heap.get(start..start.saturating_add(len as usize)) else { break };
            at = start + len as usize;
            if b.ends_with(&[0]) && b.windows(17).any(|w| w == b"compiler-version\0") {
                let parts: Vec<&[u8]> = b[..b.len() - 1].split(|&c| c == 0).collect();
                if parts.len().is_multiple_of(2) {
                    options = parts
                        .chunks(2)
                        .take(256)
                        .map(|kv| (String::from_utf8_lossy(kv[0]).into_owned(), String::from_utf8_lossy(kv[1]).into_owned()))
                        .collect();
                    break;
                }
            }
        }
    }
    Ok((options, identity))
}

/// The C# or VB compiler options a portable PDB's recorded options stand for, as candidate
/// flags: `optimization` (`release` is `/optimize+`) and the language version.
pub fn dotnet_option_flags(options: &[(String, String)]) -> Vec<String> {
    let get = |k: &str| options.iter().find(|(key, _)| key == k).map(|(_, v)| v.as_str());
    let mut flags = Vec::new();
    match get("optimization") {
        Some(v) if v.starts_with("release") => flags.push("/optimize+".to_string()),
        Some(v) if v.starts_with("debug") => flags.push("/optimize-".to_string()),
        _ => {}
    }
    if let Some(v) = get("language-version").filter(|v| !v.is_empty() && v.chars().all(|c| c.is_ascii_alphanumeric() || c == '.')) {
        flags.push(format!("/langversion:{v}"));
    }
    if get("checked") == Some("True") {
        flags.push("/checked+".to_string());
    }
    flags
}

/// The flags in a compile command line that shape the code it makes: include folders, macros,
/// output and listing names, precompiled headers, warnings and the source file itself are left out.
/// `/x` is written `-x`.
pub fn codegen_flags(command_line: &str) -> Vec<String> {
    let mut args = Vec::new();
    let (mut cur, mut quoted, mut any) = (String::new(), false, false);
    for ch in command_line.chars() {
        match ch {
            '"' => {
                quoted = !quoted;
                any = true;
            }
            c if c.is_whitespace() && !quoted => {
                if any {
                    args.push(std::mem::take(&mut cur));
                    any = false;
                }
            }
            c => {
                cur.push(c);
                any = true;
            }
        }
    }
    if any {
        args.push(cur);
    }
    const DROP_PREFIX: &[&str] = &[
        "I",
        "D",
        "U",
        "Fo",
        "Fd",
        "Fp",
        "Fa",
        "Fe",
        "FI",
        "Fm",
        "FR",
        "Fr",
        "Yu",
        "Yc",
        "wd",
        "we",
        "wo",
        "w1",
        "w2",
        "w3",
        "w4",
        "W",
        "external",
        "errorReport",
        "sourceDependencies",
        "experimental:external",
    ];
    const DROP: &[&str] = &["c", "nologo", "FS", "showIncludes", "X", "MP", "bigobj", "diagnostics:caret", "diagnostics:column", "diagnostics:classic"];
    args.into_iter()
        .filter_map(|a| {
            let body = a.strip_prefix('-').or_else(|| a.strip_prefix('/'))?;
            // A source file or a response file isn't a flag.
            if body.is_empty() || DROP.contains(&body) || DROP_PREFIX.iter().any(|p| body.starts_with(p)) {
                return None;
            }
            Some(format!("-{body}"))
        })
        .collect()
}

struct PdbNames<'a, 't> {
    finder: &'a pdb::TypeFinder<'t>,
}

impl PdbNames<'_, '_> {
    fn data(&self, index: pdb::TypeIndex) -> Option<pdb::TypeData<'_>> {
        self.finder.find(index).ok()?.parse().ok()
    }

    /// The fields of a field list (following its continuations), as members.
    fn members(&self, list: pdb::TypeIndex) -> (Vec<Member>, bool) {
        let mut out = Vec::new();
        let mut next = Some(list);
        let mut hops = 0;
        while let Some(index) = next {
            hops += 1;
            let Some(pdb::TypeData::FieldList(fl)) = self.data(index).filter(|_| hops < 64) else { break };
            for f in &fl.fields {
                if out.len() >= MAX_MEMBERS {
                    return (out, true);
                }
                match f {
                    pdb::TypeData::Member(m) => {
                        let bits = match self.data(m.field_type) {
                            Some(pdb::TypeData::Bitfield(b)) => Some((u64::from(b.position), u64::from(b.length), b.underlying_type)),
                            _ => None,
                        };
                        let shown = bits.map(|(_, _, u)| u).unwrap_or(m.field_type);
                        out.push(Member {
                            name: cut(&m.name.to_string()),
                            offset: Some(m.offset),
                            type_name: self.name(shown, 0),
                            size: self.size(shown, 0),
                            bit_offset: bits.map(|(p, _, _)| p),
                            bit_size: bits.map(|(_, l, _)| l),
                        });
                    }
                    pdb::TypeData::BaseClass(b) => out.push(Member {
                        name: "<base>".into(),
                        offset: Some(u64::from(b.offset)),
                        type_name: self.name(b.base_class, 0),
                        size: self.size(b.base_class, 0),
                        bit_offset: None,
                        bit_size: None,
                    }),
                    _ => {}
                }
            }
            next = fl.continuation;
        }
        (out, false)
    }

    fn enumerators(&self, list: pdb::TypeIndex) -> (Vec<Enumerator>, bool) {
        let mut out = Vec::new();
        let mut next = Some(list);
        let mut hops = 0;
        while let Some(index) = next {
            hops += 1;
            let Some(pdb::TypeData::FieldList(fl)) = self.data(index).filter(|_| hops < 64) else { break };
            for f in &fl.fields {
                if out.len() >= MAX_MEMBERS {
                    return (out, true);
                }
                if let pdb::TypeData::Enumerate(e) = f {
                    let value = match e.value {
                        pdb::Variant::U8(v) => Value::from(v),
                        pdb::Variant::U16(v) => Value::from(v),
                        pdb::Variant::U32(v) => Value::from(v),
                        pdb::Variant::U64(v) => Value::from(v),
                        pdb::Variant::I8(v) => Value::from(v),
                        pdb::Variant::I16(v) => Value::from(v),
                        pdb::Variant::I32(v) => Value::from(v),
                        pdb::Variant::I64(v) => Value::from(v),
                    };
                    out.push(Enumerator { name: cut(&e.name.to_string()), value });
                }
            }
            next = fl.continuation;
        }
        (out, false)
    }

    fn name(&self, index: pdb::TypeIndex, depth: usize) -> String {
        if depth > NAME_DEPTH {
            return "…".into();
        }
        let Some(data) = self.data(index) else { return format!("<type 0x{:x}>", index.0) };
        let s = match data {
            pdb::TypeData::Primitive(p) => {
                let base = primitive_name(p.kind);
                if p.indirection.is_some() { format!("{base} *") } else { base.to_string() }
            }
            pdb::TypeData::Class(c) => format!("{} {}", if c.kind == pdb::ClassKind::Class { "class" } else { "struct" }, c.name),
            pdb::TypeData::Union(u) => format!("union {}", u.name),
            pdb::TypeData::Enumeration(e) => format!("enum {}", e.name),
            pdb::TypeData::Pointer(p) => format!("{} {}", self.name(p.underlying_type, depth + 1), if p.attributes.is_reference() { "&" } else { "*" }),
            pdb::TypeData::Modifier(m) => {
                let mut s = self.name(m.underlying_type, depth + 1);
                if m.volatile {
                    s = format!("volatile {s}");
                }
                if m.constant {
                    s = format!("const {s}");
                }
                s
            }
            pdb::TypeData::Array(a) => {
                let elem = self.size(a.element_type, depth + 1).filter(|s| *s > 0);
                let mut s = self.name(a.element_type, depth + 1);
                // Dimensions are byte sizes, each including the ones below it.
                let mut below = elem;
                for d in &a.dimensions {
                    match below {
                        Some(b) => {
                            s.push_str(&format!("[{}]", u64::from(*d) / b));
                            below = Some(u64::from(*d));
                        }
                        None => s.push_str("[]"),
                    }
                }
                s
            }
            pdb::TypeData::Bitfield(b) => format!("{} : {}", self.name(b.underlying_type, depth + 1), b.length),
            pdb::TypeData::Procedure(p) => format!("fn(…) -> {}", p.return_type.map(|r| self.name(r, depth + 1)).unwrap_or_else(|| "void".into())),
            pdb::TypeData::MemberFunction(m) => format!("fn(…) -> {}", self.name(m.return_type, depth + 1)),
            other => other.name().map(|n| n.to_string().into_owned()).unwrap_or_else(|| "?".into()),
        };
        cut(&s)
    }

    fn size(&self, index: pdb::TypeIndex, depth: usize) -> Option<u64> {
        if depth > NAME_DEPTH {
            return None;
        }
        match self.data(index)? {
            pdb::TypeData::Primitive(p) => match p.indirection {
                Some(pdb::Indirection::Near16 | pdb::Indirection::Far16 | pdb::Indirection::Huge16) => Some(2),
                Some(pdb::Indirection::Near32 | pdb::Indirection::Far32) => Some(4),
                Some(pdb::Indirection::Near64) => Some(8),
                Some(pdb::Indirection::Near128) => Some(16),
                None => primitive_size(p.kind),
            },
            pdb::TypeData::Class(c) => Some(c.size),
            pdb::TypeData::Union(u) => Some(u.size),
            pdb::TypeData::Enumeration(e) => self.size(e.underlying_type, depth + 1),
            pdb::TypeData::Pointer(p) => Some(u64::from(p.attributes.size())),
            pdb::TypeData::Modifier(m) => self.size(m.underlying_type, depth + 1),
            pdb::TypeData::Array(a) => a.dimensions.last().map(|d| u64::from(*d)),
            pdb::TypeData::Bitfield(b) => self.size(b.underlying_type, depth + 1),
            _ => None,
        }
    }
}

fn primitive_name(k: pdb::PrimitiveKind) -> &'static str {
    use pdb::PrimitiveKind as K;
    match k {
        K::NoType => "<no type>",
        K::Void => "void",
        K::Char | K::RChar => "char",
        K::UChar => "unsigned char",
        K::WChar => "wchar_t",
        K::RChar16 => "char16_t",
        K::RChar32 => "char32_t",
        K::I8 => "int8_t",
        K::U8 => "uint8_t",
        K::Short | K::I16 => "short",
        K::UShort | K::U16 => "unsigned short",
        K::Long | K::I32 => "int",
        K::ULong | K::U32 => "unsigned int",
        K::Quad | K::I64 => "long long",
        K::UQuad | K::U64 => "unsigned long long",
        K::Octa | K::I128 => "__int128",
        K::UOcta | K::U128 => "unsigned __int128",
        K::F16 => "half",
        K::F32 | K::F32PP => "float",
        K::F48 => "float48",
        K::F64 => "double",
        K::F80 => "long double",
        K::F128 => "float128",
        K::Complex32 => "complex float",
        K::Complex64 => "complex double",
        K::Complex80 => "complex long double",
        K::Complex128 => "complex float128",
        K::Bool8 => "bool",
        K::Bool16 => "bool16",
        K::Bool32 => "bool32",
        K::Bool64 => "bool64",
        K::HRESULT => "HRESULT",
        _ => "?",
    }
}

fn primitive_size(k: pdb::PrimitiveKind) -> Option<u64> {
    use pdb::PrimitiveKind as K;
    Some(match k {
        K::Char | K::RChar | K::UChar | K::I8 | K::U8 | K::Bool8 => 1,
        K::WChar | K::RChar16 | K::Short | K::UShort | K::I16 | K::U16 | K::F16 | K::Bool16 => 2,
        K::RChar32 | K::Long | K::ULong | K::I32 | K::U32 | K::F32 | K::F32PP | K::Bool32 | K::HRESULT => 4,
        K::F48 => 6,
        K::Quad | K::UQuad | K::I64 | K::U64 | K::F64 | K::Bool64 | K::Complex32 => 8,
        K::F80 => 10,
        K::Octa | K::UOcta | K::I128 | K::U128 | K::F128 | K::Complex64 => 16,
        _ => return None,
    })
}

#[cfg(test)]
#[path = "debuginfo_tests.rs"]
mod tests;

use super::*;
use gimli::write::{AttributeValue, DwarfUnit, EndianVec, Expression, Sections};

/// An ELF holding DWARF for a few xv6-like types, written with gimli and object: a struct with a
/// nested array, a pointer and an enum field; a bitfield; a union; an enum; a typedef; and a type
/// whose name is only on its declaration (`DW_AT_specification`), in a namespace.
fn elf_with_dwarf() -> Vec<u8> {
    let encoding = gimli::Encoding { format: gimli::Format::Dwarf32, version: 4, address_size: 8 };
    let mut dwarf = DwarfUnit::new(encoding);
    let root = dwarf.unit.root();
    let add = |dwarf: &mut DwarfUnit, parent, tag, attrs: Vec<(gimli::DwAt, AttributeValue)>| {
        let id = dwarf.unit.add(parent, tag);
        for (name, value) in attrs {
            dwarf.unit.get_mut(id).set(name, value);
        }
        id
    };
    let name = |dwarf: &mut DwarfUnit, s: &str| AttributeValue::StringRef(dwarf.strings.add(s));
    let n = name(&mut dwarf, "int");
    let int = add(&mut dwarf, root, gimli::DW_TAG_base_type, vec![(gimli::DW_AT_name, n), (gimli::DW_AT_byte_size, AttributeValue::Udata(4))]);
    let n = name(&mut dwarf, "char");
    let ch = add(&mut dwarf, root, gimli::DW_TAG_base_type, vec![(gimli::DW_AT_name, n), (gimli::DW_AT_byte_size, AttributeValue::Udata(1))]);
    let n = name(&mut dwarf, "uint64");
    let u64t = add(&mut dwarf, root, gimli::DW_TAG_base_type, vec![(gimli::DW_AT_name, n), (gimli::DW_AT_byte_size, AttributeValue::Udata(8))]);
    // enum procstate { UNUSED, USED, SLEEPING, RUNNABLE, RUNNING, ZOMBIE };
    let n = name(&mut dwarf, "procstate");
    let state = add(
        &mut dwarf,
        root,
        gimli::DW_TAG_enumeration_type,
        vec![(gimli::DW_AT_name, n), (gimli::DW_AT_byte_size, AttributeValue::Udata(4)), (gimli::DW_AT_type, AttributeValue::UnitRef(int))],
    );
    for (i, v) in ["UNUSED", "USED", "SLEEPING", "RUNNABLE", "RUNNING", "ZOMBIE"].iter().enumerate() {
        let n = name(&mut dwarf, v);
        add(&mut dwarf, state, gimli::DW_TAG_enumerator, vec![(gimli::DW_AT_name, n), (gimli::DW_AT_const_value, AttributeValue::Sdata(i as i64))]);
    }
    // typedef uint64 *pagetable_t;
    let ptr = add(
        &mut dwarf,
        root,
        gimli::DW_TAG_pointer_type,
        vec![(gimli::DW_AT_byte_size, AttributeValue::Udata(8)), (gimli::DW_AT_type, AttributeValue::UnitRef(u64t))],
    );
    let n = name(&mut dwarf, "pagetable_t");
    let pagetable_t = add(&mut dwarf, root, gimli::DW_TAG_typedef, vec![(gimli::DW_AT_name, n), (gimli::DW_AT_type, AttributeValue::UnitRef(ptr))]);
    // char name[16];
    let arr = add(&mut dwarf, root, gimli::DW_TAG_array_type, vec![(gimli::DW_AT_type, AttributeValue::UnitRef(ch))]);
    add(&mut dwarf, arr, gimli::DW_TAG_subrange_type, vec![(gimli::DW_AT_upper_bound, AttributeValue::Udata(15))]);
    // struct proc { enum procstate state; int pid; uint64 sz; pagetable_t pagetable; char name[16]; int flag:3; };
    let n = name(&mut dwarf, "proc");
    let proc_ = add(&mut dwarf, root, gimli::DW_TAG_structure_type, vec![(gimli::DW_AT_name, n), (gimli::DW_AT_byte_size, AttributeValue::Udata(48))]);
    let mut loc = Expression::new();
    loc.op_plus_uconst(8);
    let fields: Vec<(&str, gimli::write::UnitEntryId, AttributeValue)> = vec![
        ("state", state, AttributeValue::Udata(0)),
        ("pid", int, AttributeValue::Udata(4)),
        ("sz", u64t, AttributeValue::Exprloc(loc)),
        ("pagetable", pagetable_t, AttributeValue::Udata(16)),
        ("name", arr, AttributeValue::Udata(24)),
    ];
    for (field, ty, at) in fields {
        let n = name(&mut dwarf, field);
        add(
            &mut dwarf,
            proc_,
            gimli::DW_TAG_member,
            vec![(gimli::DW_AT_name, n), (gimli::DW_AT_type, AttributeValue::UnitRef(ty)), (gimli::DW_AT_data_member_location, at)],
        );
    }
    let n = name(&mut dwarf, "flag");
    add(
        &mut dwarf,
        proc_,
        gimli::DW_TAG_member,
        vec![
            (gimli::DW_AT_name, n),
            (gimli::DW_AT_type, AttributeValue::UnitRef(int)),
            (gimli::DW_AT_bit_size, AttributeValue::Udata(3)),
            (gimli::DW_AT_data_bit_offset, AttributeValue::Udata(320)),
        ],
    );
    // union u { int i; char c; };
    let n = name(&mut dwarf, "u");
    let un = add(&mut dwarf, root, gimli::DW_TAG_union_type, vec![(gimli::DW_AT_name, n), (gimli::DW_AT_byte_size, AttributeValue::Udata(4))]);
    for (field, ty) in [("i", int), ("c", ch)] {
        let n = name(&mut dwarf, field);
        add(&mut dwarf, un, gimli::DW_TAG_member, vec![(gimli::DW_AT_name, n), (gimli::DW_AT_type, AttributeValue::UnitRef(ty))]);
    }
    // namespace kernel { struct spinlock; }  then the definition, named only by its specification.
    let n = name(&mut dwarf, "kernel");
    let ns = add(&mut dwarf, root, gimli::DW_TAG_namespace, vec![(gimli::DW_AT_name, n)]);
    let n = name(&mut dwarf, "spinlock");
    let decl = add(&mut dwarf, ns, gimli::DW_TAG_structure_type, vec![(gimli::DW_AT_name, n), (gimli::DW_AT_declaration, AttributeValue::Flag(true))]);
    let def = add(
        &mut dwarf,
        root,
        gimli::DW_TAG_structure_type,
        vec![(gimli::DW_AT_specification, AttributeValue::UnitRef(decl)), (gimli::DW_AT_byte_size, AttributeValue::Udata(8))],
    );
    let n = name(&mut dwarf, "locked");
    add(
        &mut dwarf,
        def,
        gimli::DW_TAG_member,
        vec![(gimli::DW_AT_name, n), (gimli::DW_AT_type, AttributeValue::UnitRef(u64t)), (gimli::DW_AT_data_member_location, AttributeValue::Udata(0))],
    );
    let producer = name(&mut dwarf, "GNU C17 13.3.0 -O2");
    dwarf.unit.get_mut(root).set(gimli::DW_AT_producer, producer);

    let mut sections = Sections::new(EndianVec::new(gimli::LittleEndian));
    dwarf.write(&mut sections).unwrap();
    let mut obj = object::write::Object::new(object::BinaryFormat::Elf, object::Architecture::X86_64, object::Endianness::Little);
    sections
        .for_each(|id, data| -> Result<(), ()> {
            if !data.slice().is_empty() {
                let s = obj.add_section(Vec::new(), id.name().as_bytes().to_vec(), object::SectionKind::Debug);
                obj.append_section_data(s, data.slice(), 1);
            }
            Ok(())
        })
        .unwrap();
    obj.write().unwrap()
}

fn find<'a>(t: &'a DebugTypes, name: &str) -> &'a TypeDef {
    t.types.iter().find(|x| x.name == name).unwrap_or_else(|| panic!("{name} not in {:?}", t.types.iter().map(|x| &x.name).collect::<Vec<_>>()))
}

#[test]
fn dwarf_structs_enums_typedefs_and_bitfields_are_laid_out() {
    let elf = elf_with_dwarf();
    assert!(has_dwarf(&elf));
    let t = dwarf_types(&elf).unwrap();
    assert_eq!(t.format, "DWARF");
    let p = find(&t, "proc");
    assert_eq!((p.kind, p.size), ("struct", Some(48)));
    let fields: Vec<(&str, Option<u64>, &str, Option<u64>)> = p.members.iter().map(|m| (m.name.as_str(), m.offset, m.type_name.as_str(), m.size)).collect();
    assert_eq!(
        fields,
        [
            ("state", Some(0), "enum procstate", Some(4)),
            ("pid", Some(4), "int", Some(4)),
            ("sz", Some(8), "uint64", Some(8)),
            ("pagetable", Some(16), "pagetable_t", Some(8)),
            ("name", Some(24), "char[16]", Some(16)),
            ("flag", Some(40), "int", Some(4)),
        ],
        "an offset as a location expression (sz) and a bitfield's byte offset from its bit offset"
    );
    let flag = p.members.iter().find(|m| m.name == "flag").unwrap();
    assert_eq!((flag.bit_offset, flag.bit_size), (Some(320), Some(3)));
    let e = find(&t, "procstate");
    assert_eq!((e.kind, e.size, e.target.as_deref()), ("enum", Some(4), Some("int")));
    assert_eq!(e.enumerators.iter().map(|v| (v.name.as_str(), v.value.as_i64())).collect::<Vec<_>>()[3], ("RUNNABLE", Some(3)));
    let td = find(&t, "pagetable_t");
    assert_eq!((td.kind, td.target.as_deref(), td.size), ("typedef", Some("uint64 *"), Some(8)));
    let u = find(&t, "u");
    assert!(u.kind == "union" && u.members.iter().all(|m| m.offset == Some(0)), "{u:?}");
    // Named only through its declaration, in a namespace; the declaration itself isn't listed.
    let s = find(&t, "kernel::spinlock");
    assert_eq!((s.size, s.members[0].name.as_str()), (Some(8), "locked"));
    assert_eq!(t.types.iter().filter(|x| x.name.ends_with("spinlock")).count(), 1);
}

#[test]
fn files_without_dwarf_say_so() {
    assert!(!has_dwarf(b"not an object file"));
    assert!(dwarf_types(b"not an object file").is_err());
    let obj = object::write::Object::new(object::BinaryFormat::Elf, object::Architecture::X86_64, object::Endianness::Little).write().unwrap();
    assert!(!has_dwarf(&obj));
    assert!(dwarf_types(&obj).unwrap().types.is_empty());
    assert!(pdb_types(b"not a pdb").is_err());
    assert!(pdb_reference(&obj).is_none());
    assert!(dwarf_producers(&obj, 8).is_empty() && dwarf_producers(b"not an object file", 8).is_empty());
}

/// Each compile unit's producer names the compiler that built it (the toolchain tool's strongest tell).
#[test]
fn a_compile_units_producer_is_read() {
    assert_eq!(dwarf_producers(&elf_with_dwarf(), 8), ["GNU C17 13.3.0 -O2"]);
    assert!(dwarf_producers(&elf_with_dwarf(), 0).is_empty());
}

/// The test program's own debug information: DWARF in it on Linux, its PDB on Windows (MSVC).
#[test]
fn this_programs_own_debug_information_is_read() {
    let Ok(exe) = std::env::current_exe() else { return };
    let Ok(bytes) = std::fs::read(&exe) else { return };
    if has_dwarf(&bytes) {
        let t = dwarf_types(&bytes).unwrap();
        eprintln!("read {} DWARF types from {}", t.types.len(), exe.display());
        assert!(t.types.iter().any(|x| x.name.ends_with("String") && x.kind == "struct"), "{} types", t.types.len());
        return;
    }
    let Some(r) = pdb_reference(&bytes) else { return };
    let pdb_path = [std::path::PathBuf::from(&r.path), exe.with_extension("pdb")].into_iter().find(|p| p.is_file());
    let Some(pdb_path) = pdb_path else { return };
    eprintln!("reading {}", pdb_path.display());
    let (t, id) = pdb_types(&std::fs::read(pdb_path).unwrap()).unwrap();
    assert_eq!((id.guid.as_str(), id.age), (r.guid.as_str(), r.age), "the PDB the program names");
    // Development builds carry line tables only (#1584): types are there with CARGO_PROFILE_DEV_DEBUG=2.
    let Some(s) = t.types.iter().find(|x| x.name == "alloc::string::String") else {
        assert!(std::env::var("CARGO_PROFILE_DEV_DEBUG").as_deref() != Ok("2"), "{} types", t.types.len());
        return;
    };
    assert_eq!((s.kind, s.size), ("struct", Some(24)));
    assert!(s.members.iter().any(|m| m.offset == Some(0)), "{s:?}");
}

#[test]
fn a_command_line_keeps_only_the_flags_that_shape_code() {
    let line = r#"-nologo -DUNICODE -D"X=&F[0]" -ID:\inc -I "C:\a b\inc" /Ob0 -Od -GF -Gy -X -wd4819 -GS- -arch:IA32 -W3 -WX -Zi -hotpatch -RTC1 -YuD:/pch.h -FpD:\x.pch -FID:/pch.h -showIncludes -FS -c -MT -TC D:\src\query.c"#;
    assert_eq!(codegen_flags(line), ["-Ob0", "-Od", "-GF", "-Gy", "-GS-", "-arch:IA32", "-Zi", "-hotpatch", "-RTC1", "-MT", "-TC"]);
    assert!(codegen_flags("").is_empty() && codegen_flags("\"unclosed -O2").is_empty());
}

#[test]
fn how_this_programs_objects_were_compiled_is_read_from_its_pdb() {
    let Ok(exe) = std::env::current_exe() else { return };
    let Ok(bytes) = std::fs::read(&exe) else { return };
    let Some(r) = pdb_reference(&bytes) else { return };
    let Some(pdb_path) = [std::path::PathBuf::from(&r.path), exe.with_extension("pdb")].into_iter().find(|p| p.is_file()) else { return };
    let (all, id) = pdb_compilands(&std::fs::read(pdb_path).unwrap()).unwrap();
    assert_eq!(id.guid, r.guid, "the PDB the program names");
    // rustc records itself as each crate's compiler, with its version.
    assert!(
        all.iter().any(|c| c.compiler.as_deref().is_some_and(|n| n.contains("rustc")) && c.version.is_some()),
        "{:?}",
        all.iter().take(5).collect::<Vec<_>>()
    );
}

/// A portable PDB of two streams: `#Pdb` (its id) and `#Blob` (the given blobs).
fn portable_pdb(guid: [u8; 16], blobs: &[&[u8]]) -> Vec<u8> {
    let mut heap = vec![0u8];
    for b in blobs {
        assert!(b.len() < 0x80);
        heap.push(b.len() as u8);
        heap.extend_from_slice(b);
    }
    while !heap.len().is_multiple_of(4) {
        heap.push(0);
    }
    let mut pdb_stream = guid.to_vec();
    pdb_stream.extend_from_slice(&[1, 2, 3, 4]);
    let version = b"PDB v1.0\0\0\0\0";
    let mut out = Vec::new();
    out.extend_from_slice(b"BSJB");
    out.extend_from_slice(&[1, 0, 1, 0, 0, 0, 0, 0]);
    out.extend_from_slice(&(version.len() as u32).to_le_bytes());
    out.extend_from_slice(version);
    out.extend_from_slice(&[0, 0, 2, 0]);
    let headers = 8 + 8 + 8 + 8;
    let pdb_at = out.len() + headers;
    let blob_at = pdb_at + pdb_stream.len();
    out.extend_from_slice(&(pdb_at as u32).to_le_bytes());
    out.extend_from_slice(&(pdb_stream.len() as u32).to_le_bytes());
    out.extend_from_slice(b"#Pdb\0\0\0\0");
    out.extend_from_slice(&(blob_at as u32).to_le_bytes());
    out.extend_from_slice(&(heap.len() as u32).to_le_bytes());
    out.extend_from_slice(b"#Blob\0\0\0");
    out.extend_from_slice(&pdb_stream);
    out.extend_from_slice(&heap);
    out
}

#[test]
fn a_portable_pdbs_recorded_compiler_options_are_read() {
    let guid = [0x78, 0x56, 0x34, 0x12, 0xbc, 0x9a, 0xf0, 0xde, 1, 2, 3, 4, 5, 6, 7, 8];
    let options: &[u8] = b"language\0C#\0language-version\x0010.0\0compiler-version\x004.8.0-7.23572.1+abc\0optimization\0release\0checked\0False\0";
    let (got, id) = portable_pdb_options(&portable_pdb(guid, &[b"\x01\x02", options, b"\x05"])).unwrap();
    assert_eq!(id.guid, "12345678-9ABC-DEF0-0102-030405060708");
    assert!(got.contains(&("compiler-version".into(), "4.8.0-7.23572.1+abc".into())), "{got:?}");
    assert_eq!(dotnet_option_flags(&got), ["/optimize+", "/langversion:10.0"]);
    // An older compiler writes no options; a metadata file without #Pdb isn't a PDB.
    assert!(portable_pdb_options(&portable_pdb(guid, &[b"\x01"])).unwrap().0.is_empty());
    assert!(portable_pdb_options(b"Microsoft C/C++ MSF 7.00").is_err());
    let mut cut = portable_pdb(guid, &[options]);
    for n in [3usize, 20, 40, 60, 90] {
        cut.truncate(cut.len().min(n));
        let _ = portable_pdb_options(&cut);
    }
}

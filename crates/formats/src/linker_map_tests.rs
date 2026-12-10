use super::*;

const GNU: &str = "Archive member included to satisfy reference by file (symbol)

Memory Configuration

Linker script and memory map

.text           0x00401000      0x300
 .text          0x00401000       0x40 *Internal*
                0x00401000                __$dll$kernel32$Sleep
 .text.n_p$demo_$$_twice$longint$$longint
                0x00401040       0x30 demo.o
                0x00401040                P$DEMO_$$_TWICE$LONGINT$$LONGINT
 .text.n__main  0x00401070       0x90 demo.o
                0x00401070                PASCALMAIN
                0x00401070                _main
 .text.n_system_$$_move
                0x00401100      0x200 C:\\fpc\\units\\rtl\\system.o
                0x00401100                SYSTEM_$$_MOVE
                0x00401180                SYSTEM_$$_FILLCHAR
                0x00401200                end_marker = .

.data           0x00402000       0x10
 .data          0x00402000       0x10 demo.o
                0x00402000                U_$P$DEMO_$$_COUNT
";

#[test]
fn a_gnu_map_gives_each_function_its_place_size_and_object() {
    let m = parse(GNU).unwrap();
    assert_eq!(m.format, "GNU ld");
    let f = |n: &str| m.functions.iter().find(|f| f.name == n).unwrap_or_else(|| panic!("{n} in {:?}", m.functions));
    // A long input section name puts its address on the next line.
    let twice = f("P$DEMO_$$_TWICE$LONGINT$$LONGINT");
    assert_eq!((twice.place, twice.size, twice.object.as_deref()), (Place::Address(0x401040), Some(0x30), Some("demo.o")));
    // Two names for one function: both, each bounded by the section.
    assert_eq!(f("PASCALMAIN").size, Some(0x90));
    assert_eq!(f("_main").place, Place::Address(0x401070));
    // Two functions in one input section: the first ends at the second.
    assert_eq!(f("SYSTEM_$$_MOVE").size, Some(0x80));
    assert_eq!(f("SYSTEM_$$_FILLCHAR").size, Some(0x180));
    assert!(f("SYSTEM_$$_MOVE").object.as_deref().is_some_and(|o| o.ends_with("system.o")));
    // Assignments and data aren't functions; a linker-made stub has no object.
    assert!(m.functions.iter().all(|f| f.name != "end_marker" && !f.name.starts_with("U_$")));
    assert_eq!(f("__$dll$kernel32$Sleep").object, None);
}

const DELPHI: &str = "
 Start         Length     Name                   Class
 0001:00000000 00000300H .text                   CODE
 0002:00000000 00000020H .data                   DATA


Detailed map of segments

 0001:00000000 00000200 C=CODE     S=.text    G=(none)   M=System   ACBP=A9
 0001:00000200 00000100 C=CODE     S=.text    G=(none)   M=demo     ACBP=A9
 0002:00000000 00000020 C=DATA     S=.data    G=DGROUP   M=System   ACBP=A9


  Address         Publics by Name

 0001:00000010       @Move


  Address         Publics by Value

 0001:00000010       @Move
 0001:00000090       @FillChar
 0001:00000200       Twice
 0001:00000240       demo
 0002:00000004       Count

Line numbers for demo(demo.dpr) segment .text

     4 0001:00000200     5 0001:00000204     9 0001:00000240

Program entry point at 0001:00000240
";

#[test]
fn a_delphi_map_gives_units_lines_and_the_entry() {
    let m = parse(DELPHI).unwrap();
    assert_eq!(m.format, "Delphi");
    let f = |n: &str| m.functions.iter().find(|f| f.name == n).unwrap_or_else(|| panic!("{n} in {:?}", m.functions));
    assert_eq!((f("@Move").place, f("@Move").size, f("@Move").object.as_deref()), (Place::Segment(1, 0x10), Some(0x80), Some("System")));
    // The last of a unit ends with the unit, not at the next unit's first.
    assert_eq!(f("@FillChar").size, Some(0x200 - 0x90));
    assert_eq!((f("Twice").object.as_deref(), f("Twice").size), (Some("demo"), Some(0x40)));
    assert_eq!(f("demo").size, Some(0x300 - 0x240));
    // Data publics aren't functions; names are listed once though the map lists them twice.
    assert!(m.functions.iter().all(|f| f.name != "Count"));
    assert_eq!(m.functions.iter().filter(|f| f.name == "@Move").count(), 1);
    assert_eq!(m.lines.len(), 3);
    assert_eq!(m.lines[2], MapLine { file: "demo.dpr".into(), line: 9, place: Place::Segment(1, 0x240) });
    assert_eq!(m.entry, Some(Place::Segment(1, 0x240)));
    // Segment 1 is the program's first section.
    assert_eq!(m.entry.unwrap().resolve(&[0x401000, 0x402000]), Some(0x401240));
    assert_eq!(Place::Segment(3, 0).resolve(&[0x401000]), None);
    assert_eq!(Place::Segment(0, 0).resolve(&[0x401000]), None);
}

const MSVC: &str = " demo

 Timestamp is 5f000000 (Sat Jul  4 00:00:00 2020)

 Preferred load address is 00400000

 Start         Length     Name                   Class
 0001:00000000 00001000H .text                   CODE

  Address         Publics by Value              Rva+Base       Lib:Object

 0000:00000000       ___safe_se_handler_count   00000000     <absolute>
 0001:00000000       _twice                     00401000 f   demo.obj
 0001:00000020       _main                      00401020 f   demo.obj
 0001:00000080       _memcpy                    00401080 f   libcmt:memcpy.obj
 0002:00000000       _count                     00402000     demo.obj

 entry point at        0001:00000020
";

#[test]
fn an_msvc_map_gives_functions_at_their_addresses() {
    let m = parse(MSVC).unwrap();
    assert_eq!((m.format, m.base), ("MSVC", Some(0x400000)));
    let names: Vec<&str> = m.functions.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["_twice", "_main", "_memcpy"]);
    assert_eq!((m.functions[0].place, m.functions[0].size), (Place::Address(0x401000), Some(0x20)));
    assert_eq!(m.functions[2].object.as_deref(), Some("libcmt:memcpy.obj"));
    assert_eq!(m.entry, Some(Place::Segment(1, 0x20)));
}

#[test]
fn text_that_isnt_a_map_or_is_broken_is_read_without_a_panic() {
    assert!(parse("").is_none() && parse("hello\nworld").is_none());
    let hostile = [
        "Linker script and memory map\n .text 0xFFFFFFFFFFFFFFFF 0xFFFFFFFFFFFFFFFF x.o\n                0xFFFFFFFFFFFFFFFF                f\n",
        "Linker script and memory map\n .text\n\n                0x10\n                0x10 0x\n",
        "Linker script and memory map\n .text.a\n                0x400 0x10 a.o\n                0x400                a\n",
        "Detailed map of segments\n FFFF:FFFFFFFFFFFFFFFF FFFFFFFFFFFFFFFF C=CODE M=x\n  Address         Publics by Value\n FFFF:FFFFFFFFFFFFFFFF x\n :1 y\nLine numbers for (\n 1 2 3 0001:\n",
        "Preferred load address is zz\n Publics by Value\n 0001:00000000 a zz f\n 0001:0 b 10 f\n",
    ];
    for h in hostile {
        let _ = parse(h);
    }
    let many = format!(
        "Linker script and memory map\n.text 0x0 0x{:x}\n .text 0x0 0x{:x} a.o\n{}",
        MAX_ENTRIES * 2,
        MAX_ENTRIES * 2,
        "                0x10                f\n".repeat(1000)
    );
    assert!(parse(&many).unwrap().functions.len() <= MAX_ENTRIES);
}

use super::*;
use craft_anything_formats::Arch;

const BASE: u64 = 0x4080_0000;

/// A 68k ROM in miniature: Apple's INITVIA's first two writes, the VIA2 base, `rts`, then a table.
fn rom() -> Arc<Image> {
    let mut b = vec![
        0x11, 0x7C, 0x00, 0x3F, 0x06, 0x00, // $40800000 move.b #$3F,$0600(a0)
        0x11, 0x7C, 0x00, 0x87, 0x04, 0x00, // $40800006 move.b #$87,$0400(a0)
        0x20, 0x7C, 0x50, 0xF0, 0x20, 0x00, // $4080000C movea.l #$50F02000,a0
        0x4E, 0x75, // $40800012 rts
    ];
    b.resize(0x20, 0x4E);
    b.extend([0x09, 0xC0, 0x04, 0x4C, 0x0B, 0x50, 0x0C, 0x04]); // $40800020: a register table
    b.resize(0x40, 0);
    Arc::new(Image::raw(Arc::from(b), Arch::M68k, BASE))
}

fn scan(files: &[(&str, &str)]) -> Scan {
    let d = tempfile::tempdir().unwrap();
    for (name, text) in files {
        let p = d.path().join(name);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }
    check(d.path(), &[rom()])
}

fn lines(s: &Scan) -> Vec<u32> {
    s.findings.iter().map(|f| f.line).collect()
}

#[test]
fn a_constant_a_digit_or_a_bit_off_its_cited_instruction_is_found() {
    let s = scan(&[(
        "board.rs",
        "fn via() {\n\
         \x20   write(VIA1 + 0x0600, 0x3F); // $40800000: as Apple's\n\
         \x20   write(VIA1 + 0x0600, 0x3E); // $40800000: a bit off\n\
         \x20   write(VIA1 + 0x0400, 0x78); // $40800006: two digits swapped\n\
         \x20   write(VIA1 + 0x0400, 135); // $40800006: as Apple's, in decimal\n\
         \x20   write(0x50F0_0000, 0x87); // $40800006: a base of the build's own is no near miss\n\
         \x20   write(VIA1 + 0x0400, 0x97); // $40800006 NOLINT(cited-constant): this board's own\n\
         }\n",
    )]);
    assert_eq!(lines(&s), vec![3, 4], "{:#?}", s.findings);
    assert!(s.findings[0].message.contains("0x3F") && s.findings[0].message.contains("$40800000"), "{}", s.findings[0].message);
}

#[test]
fn code_under_a_routines_citation_isnt_held_to_its_values() {
    let s = scan(&[(
        "board.rs",
        "/// `INITVIA $40800000`: the VIAs.\n\
         pub fn init_via() {\n\
         \x20   store(0x50F0_2000, 0xFF);\n\
         \x20   store(0x50F0_2100, 0x7F);\n\
         }\n\
         \n\
         pub fn other() { store(0x50F0_2100, 1); }\n",
    )]);
    // Not held to the routine's values: on the System 6 rebuild every near miss there was right
    // (neighbouring low-memory globals, a value two instructions build).
    assert_eq!(lines(&s), Vec::<u32>::new(), "{:#?}", s.findings);
}

#[test]
fn a_cited_table_with_a_slip_in_it_is_found() {
    let s = scan(&[(
        "scc.rs",
        "/// Apple's SCC table at $40800020.\n\
         const SCC: [u8; 8] = [\n\
         \x20   0x09, 0xC0, 0x04, 0x4C,\n\
         \x20   0x0B, 0x50, 0x0C, 0x40,\n\
         ];\n\
         /// $40800020, as it is.\n\
         const SAME: [u8; 8] = [0x09, 0xC0, 0x04, 0x4C, 0x0B, 0x50, 0x0C, 0x04];\n\
         /// $40800020, but a different table altogether.\n\
         const OWN: [u8; 4] = [1, 2, 3, 4];\n",
    )]);
    assert_eq!(lines(&s), vec![4], "{:#?}", s.findings);
    assert!(s.findings[0].message.contains("entry 7") && s.findings[0].message.contains("0x4"), "{}", s.findings[0].message);
}

#[test]
fn assembly_comments_cite_too_and_unopened_originals_are_counted() {
    let s = scan(&[(
        "start.s",
        "    move.b #$3e,$0600(%a0)   | $40800000\n    move.b #$3f,$0600(%a0)   | $40800000\n    moveq #1,%d0  | $41000000: not in any open original\n",
    )]);
    assert_eq!(lines(&s), vec![1], "{:#?}", s.findings);
    assert_eq!(s.unresolved, 1);
}

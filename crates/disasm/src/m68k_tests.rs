use super::*;

fn d(words: &[u16]) -> Insn {
    let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_be_bytes()).collect();
    decode(&bytes, 0x1000, true).unwrap_or_else(|| panic!("{words:04x?} didn't decode"))
}

/// One instruction of each kind with its length, text, flow and references: lengths are what
/// matter most (a wrong one misreads everything after it).
#[test]
fn instructions_decode_with_their_lengths_and_operands() {
    let cases: &[(&[u16], u8, &str)] = &[
        (&[0x4e75], 2, "rts"),
        (&[0x4e56, 0xfff8], 4, "link.w a6,#-$8"),
        (&[0x2f00], 2, "move.l d0,-(sp)"),
        (&[0x206f, 0x0004], 4, "movea.l $4(sp),a0"),
        (&[0x41fa, 0x0010], 4, "lea $1012(pc),a0"),
        (&[0x7001], 2, "moveq #$1,d0"),
        (&[0x5280], 2, "addq.l #1,d0"),
        (&[0x0c80, 0x0000, 0x0010], 6, "cmpi.l #$10,d0"),
        (&[0x48e7, 0x1f30], 4, "movem.l d3-d7/a2-a3,-(sp)"),
        (&[0x4cdf, 0x0cf8], 4, "movem.l (sp)+,d3-d7/a2-a3"),
        (&[0x23c0, 0x0001, 0x0000], 6, "move.l d0,$10000.l"),
        (&[0x3030, 0x1802], 4, "move.w $2(a0,d1.l),d0"),
        (&[0x4a68, 0x0002], 4, "tst.w $2(a0)"),
        (&[0xe548], 2, "lsl.w #2,d0"),
        (&[0xa9f4], 2, "_ExitToShell"),
        (&[0xa11e], 2, "_NewPtr"),
        (&[0x4c01, 0x0800], 4, "muls.l d1,d0"),
        (&[0xf200, 0x0422], 4, "fadd.x fp1,fp0"),
    ];
    for (words, len, text) in cases {
        let i = d(words);
        assert_eq!((i.len, i.text().as_str()), (*len, *text), "{words:04x?}");
    }
    // Branches, calls and returns.
    assert_eq!(d(&[0x6000, 0x0010]).flow, Flow::Jump { target: 0x1012 });
    assert_eq!(d(&[0x6106]).flow, Flow::Call { target: 0x1008 });
    let beq = d(&[0x67fe]);
    assert_eq!((beq.flow, beq.cond.clone()), (Flow::Cond { target: 0x1000 }, Some(Cond::Eq)));
    assert_eq!(d(&[0x4eb9, 0x0000, 0x2000]).flow, Flow::Call { target: 0x2000 });
    assert_eq!(d(&[0x4e90]).flow, Flow::IndirectCall { slot: None });
    assert_eq!(d(&[0x51c8, 0xfffe]).flow, Flow::Cond { target: 0x1000 }, "dbra");
    assert_eq!(d(&[0xa9f4]).flow, Flow::Stop, "ExitToShell doesn't return");
    assert_eq!(d(&[0x41fa, 0x0010]).refs, [0x1012], "a pc-relative address is a reference");
    // A 68020 full extension word: ([bd,a0],od).
    assert_eq!(d(&[0x2030, 0x0162, 0x0010, 0x0004]).len, 8);
}

/// Hostile bytes: every first word, followed by noise, decodes or gives None without panicking,
/// and never claims more than 22 bytes.
#[test]
fn every_first_word_decodes_or_is_refused_without_panicking() {
    let mut v: u32 = 0x1234_5678;
    for op in 0..=u16::MAX {
        let mut b = op.to_be_bytes().to_vec();
        for _ in 0..10 {
            v ^= v << 13;
            v ^= v >> 17;
            v ^= v << 5;
            b.extend((v as u16).to_be_bytes());
        }
        if let Some(i) = decode(&b, u64::from(u32::MAX) - 1, true) {
            assert!((2..=22).contains(&i.len) && i.len % 2 == 0, "{op:04x}: {}", i.len);
        }
        // Cut short, it's refused rather than read past the end.
        for cut in [1, 2, 3] {
            let _ = decode(&b[..cut], 0, true);
        }
    }
}

/// System 7.5 keeps the Finder's code compressed: an application whose CODE resources are all
/// compressed reads the same as the plain one once it's parsed.
#[test]
fn a_compressed_mac_application_reads_as_its_plain_code() {
    use std::sync::Arc;
    let plain = crate::Image::parse(Arc::from(craft_anything_testkit::mac::mac_application())).unwrap();
    let packed_fork = craft_anything_testkit::mac::compressed_mac_application();
    let raw = craft_anything_formats::parse_binary(&packed_fork).unwrap();
    assert!(raw.sections.is_empty() && raw.warnings.iter().any(|w| w.contains("2 CODE segment(s) are compressed (dcmp 0 to 3)")), "{:?}", raw.warnings);
    let packed = crate::Image::parse(Arc::from(packed_fork)).unwrap();
    assert!(packed.bin.info.get("expanded").is_some_and(|i| i.starts_with("3 compressed resource(s)")), "{:?}", packed.bin.info);
    assert!(packed.bin.warnings.is_empty(), "{:?}", packed.bin.warnings);
    let code = |img: &crate::Image| -> Vec<(String, u64, Vec<u8>)> {
        img.bin
            .sections
            .iter()
            .map(|s| {
                let off = s.file_offset.unwrap() as usize;
                (s.name.clone(), s.addr, img.data[off..off + s.size as usize].to_vec())
            })
            .collect()
    };
    assert_eq!(code(&packed), code(&plain));
    assert_eq!((packed.bin.entry, &packed.a5_calls), (plain.bin.entry, &plain.a5_calls));
}

/// Write each `CODE` segment of a resource fork as raw code, for listing with GNU objdump:
/// CRAFT_ANYTHING_M68K_FORK names the fork, CRAFT_ANYTHING_M68K_OUT the folder.
#[test]
#[ignore = "set CRAFT_ANYTHING_M68K_FORK and CRAFT_ANYTHING_M68K_OUT"]
fn live_m68k_dump_code() {
    let fork = std::fs::read(std::env::var("CRAFT_ANYTHING_M68K_FORK").expect("fork")).unwrap();
    let out = std::path::PathBuf::from(std::env::var("CRAFT_ANYTHING_M68K_OUT").expect("out"));
    std::fs::create_dir_all(&out).unwrap();
    let rs = craft_anything_formats::mac_resources::parse(&fork).unwrap();
    for s in craft_anything_formats::mac_resources::code_segments(&fork, &rs) {
        std::fs::write(out.join(format!("CODE_{}.bin", s.id)), &fork[s.code_offset..s.code_offset + s.code_len]).unwrap();
        println!("CODE {} {:?}: {} bytes", s.id, s.name, s.code_len);
    }
}

/// Compare our decoding of each CODE_<id>.bin in CRAFT_ANYTHING_M68K_OUT with GNU objdump's
/// listing of it (CODE_<id>.lst, from `objdump -b binary -m m68k:68040 -D`): the length and the
/// mnemonic (GNU writes `movel` where we write `move.l`, and `bras` for `bra.s`).
#[test]
#[ignore = "set CRAFT_ANYTHING_M68K_OUT (with CODE_*.bin and CODE_*.lst)"]
fn live_m68k_listing() {
    let out = std::path::PathBuf::from(std::env::var("CRAFT_ANYTHING_M68K_OUT").expect("out"));
    let (mut same, mut total) = (0usize, 0usize);
    let mut wrong: Vec<String> = Vec::new();
    let mut by_mnemonic: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for e in std::fs::read_dir(&out).unwrap().flatten() {
        let p = e.path();
        if p.extension().is_none_or(|x| x != "bin") {
            continue;
        }
        let code = std::fs::read(&p).unwrap();
        let lst = std::fs::read_to_string(p.with_extension("lst")).unwrap();
        let rows: Vec<(u64, String)> = lst
            .lines()
            .filter_map(|l| {
                let (a, rest) = l.trim_start().split_once(':')?;
                let a = u64::from_str_radix(a.trim(), 16).ok()?;
                // "  4e75           rts" → the mnemonic after the hex words. A line with hex
                // and no mnemonic continues the instruction above it (GNU wraps after 6 bytes).
                let m = rest.split('\t').nth(2)?.split_whitespace().next()?.to_string();
                Some((a, m))
            })
            .collect();
        for (i, (a, m)) in rows.iter().enumerate() {
            let Some(next) = rows.get(i + 1).map(|r| r.0) else { continue };
            total += 1;
            let at = usize::try_from(*a).unwrap();
            let ours = decode(&code[at..], *a, true);
            // GNU elides a run of zeros ("..."), so a longer gap of zeros after it is fine.
            let len_ok = |x: &Insn| {
                let l = u64::from(x.len);
                l == next - a || l < next - a && code[at + usize::from(x.len)..usize::try_from(next).unwrap()].iter().all(|b| *b == 0)
            };
            let ok = ours.as_ref().is_some_and(|x| len_ok(x) && same_mnemonic(m, &x.mnemonic)) || ours.is_none() && m.starts_with(".short");
            if ok {
                same += 1;
            } else {
                *by_mnemonic.entry(m.clone()).or_default() += 1;
                if wrong.len() < 60 {
                    wrong.push(format!("{}:{a:#x}: GNU {m} ({} bytes), ours {:?}", p.display(), next - a, ours.map(|x| (x.text(), x.len))));
                }
            }
        }
    }
    for w in &wrong {
        println!("{w}");
    }
    println!("by GNU mnemonic: {by_mnemonic:?}");
    println!("{same} of {total} instructions the same length and mnemonic as GNU objdump's");
}

/// GNU objdump's mnemonic and our own, compared: GNU writes the size without a dot (`movel`,
/// `bras`), and lists A-line words as data (`.short`), which we name as traps.
fn same_mnemonic(gnu: &str, ours: &str) -> bool {
    let o = ours.replace('.', "");
    // GNU calls the 32-bit `divu.l <ea>,dq` (Motorola's name) `divull`, as it does `divul.l`.
    let same_division = matches!((gnu, o.as_str()), ("divull", "divul") | ("divsll", "divsl"));
    gnu == o || gnu.starts_with(".short") && ours.starts_with('_') || same_division
}

/// Our own assembly of every instruction class (`m68k_fixtures/all.s`), assembled with GNU as
/// (`-m68040 -m68881`) and listed with GNU objdump: every instruction the same length and
/// mnemonic.
#[test]
fn every_class_decodes_as_gnu_objdump_lists_it() {
    let code = include_bytes!("m68k_fixtures/all.bin");
    let rows: Vec<(u64, String)> = include_str!("m68k_fixtures/all.lst")
        .lines()
        .filter_map(|l| {
            let (a, rest) = l.trim_start().split_once(':')?;
            let m = rest.split('\t').nth(2)?.split_whitespace().next()?.to_string();
            Some((u64::from_str_radix(a.trim(), 16).ok()?, m))
        })
        .collect();
    assert!(rows.len() > 200, "{} rows", rows.len());
    let mut wrong = Vec::new();
    for (i, (a, m)) in rows.iter().enumerate() {
        let next = rows.get(i + 1).map_or(code.len() as u64, |r| r.0);
        let at = usize::try_from(*a).unwrap();
        match decode(&code[at..], *a, true) {
            Some(x) if u64::from(x.len) == next - a && same_mnemonic(m, &x.mnemonic) => {}
            got => wrong.push(format!("{a:#x}: GNU {m} ({} bytes), ours {:?}", next - a, got.map(|x| (x.text(), x.len)))),
        }
    }
    assert!(wrong.is_empty(), "{} of {} differ:\n{}", wrong.len(), rows.len(), wrong.join("\n"));
}

/// A Mac application through the whole engine: CRAFT_ANYTHING_M68K_FORK names its resource fork.
/// Prints the format, the functions found and the first instruction at each jump-table entry.
#[test]
#[ignore = "set CRAFT_ANYTHING_M68K_FORK"]
fn live_m68k_application() {
    let data: std::sync::Arc<[u8]> = std::fs::read(std::env::var("CRAFT_ANYTHING_M68K_FORK").expect("fork")).unwrap().into();
    let img = crate::Image::parse(data).unwrap();
    println!(
        "{:?} {:?} entry {:?}, {} sections, {} symbols; {:?}",
        img.bin.format,
        img.bin.arch,
        img.bin.entry,
        img.bin.sections.len(),
        img.bin.symbols.len(),
        img.bin.warnings
    );
    let prog = crate::Program::analyze(&img, &crate::Limits::default(), &crate::NoControl).unwrap();
    println!("{} functions", prog.functions.len());
    for s in img.bin.symbols.iter().take(12) {
        let first = img.decode(s.addr, true).map(|i| i.text());
        println!("{} {:#x}: {first:?}", s.name, s.addr);
    }
    let calls: usize = prog.functions.values().map(|f| f.calls.len()).sum();
    let to_jt = prog.functions.values().flat_map(|f| f.calls.iter()).filter(|c| c.target.is_some_and(|t| img.bin.symbols.iter().any(|s| s.addr == t))).count();
    println!("{calls} calls, {to_jt} of them to a jump-table routine");
    if let Some(name) = std::env::var_os("CRAFT_ANYTHING_M68K_LIFT") {
        let name = name.to_string_lossy();
        let f = prog.function_by_name(&name).expect("the function");
        let p = crate::pseudo::lift(&img, &prog, f, &|_| None);
        println!("{}\n{}", p.signature, p.text);
    }
}

/// A 68k function through the lifter and value flow: its frame is left out, a compare and branch
/// read as a comparison, a dbra loop as its count, a trap as a named call, and the result
/// returns in d0.
#[test]
fn m68k_lifts_to_readable_c_with_its_result_in_d0() {
    // link a6,#0; move.l 8(a6),d0; cmpi.l #10,d0; ble.s +2; moveq #1,d0;
    // moveq #3,d1; loop: dbra d1,loop; _SysBeep; unlk a6; rts
    let words: [u16; 13] = [0x4e56, 0x0000, 0x202e, 0x0008, 0x0c80, 0x0000, 0x000a, 0x6f02, 0x7001, 0x7203, 0x51c9, 0xfffe, 0xa9c8];
    let mut bytes: Vec<u8> = words.iter().flat_map(|w| w.to_be_bytes()).collect();
    bytes.extend([0x4e, 0x5e, 0x4e, 0x75]);
    let img = crate::Image::raw(bytes.into(), craft_anything_formats::Arch::M68k, 0x1000);
    let prog = crate::Program::analyze(&img, &crate::Limits::default(), &crate::NoControl).unwrap();
    let f = prog.functions.get(&0x1000).expect("the function");
    let text = crate::pseudo::lift(&img, &prog, f, &|_| None).text;
    for want in ["if (d0 > 10)", "--d1 == -1", "_SysBeep();", "return d0;"] {
        assert!(text.contains(want), "{want:?} in:\n{text}");
    }
    assert!(!text.contains("__asm") && !text.contains("flags"), "{text}");
    let du = crate::dataflow::def_use(&img, &prog, f, 5000, 10000);
    let ret = du.nodes.iter().find(|n| n.text.starts_with("rts")).expect("the return");
    assert!(du.edges.iter().any(|e| e.to == ret.id && e.register == "d0"), "{du:?}");
}

/// A store goes from its source to its destination, and `(An)+` / `-(An)` move the register: a
/// copy loop once read `*(a3) = *(a4)` for `move.b (a3)+,(a4)+`, with neither pointer moving.
#[test]
fn m68k_stores_copy_forward_and_move_their_pointers() {
    // loop: move.b (a3)+,(a4)+; dbf d0,loop; move.l d4,(a3)+; move.l d0,-(a1);
    // cmpm.b (a1)+,(a0)+; bne loop; tst.b (a0)+; bne loop; rts
    let bytes: Vec<u8> = vec![0x18, 0xdb, 0x51, 0xc8, 0xff, 0xfc, 0x26, 0xc4, 0x23, 0x00, 0xb1, 0x09, 0x66, 0xf2, 0x4a, 0x18, 0x66, 0xee, 0x4e, 0x75];
    let img = crate::Image::raw(bytes.into(), craft_anything_formats::Arch::M68k, 0x1000);
    let prog = crate::Program::analyze(&img, &crate::Limits::default(), &crate::NoControl).unwrap();
    let f = prog.functions.get(&0x1000).expect("the function");
    let text = crate::pseudo::lift(&img, &prog, f, &|_| None).text;
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    let at = |want: &str| lines.iter().position(|l| *l == want).unwrap_or_else(|| panic!("{want:?} in:\n{text}"));
    // The copy, then both pointers move.
    assert!(at("*(uint8_t*)(a4) = *(uint8_t*)(a3);") < at("a3 += 1;") && at("a3 += 1;") < at("a4 += 1;"), "{text}");
    assert!(at("*(uint32_t*)(a3) = d4;") < at("a3 += 4;"), "{text}");
    // -(a1) moves a1 first, then stores there.
    assert!(at("a1 -= 4;") < at("*(uint32_t*)(a1) = d0;"), "{text}");
    // A compare through (An)+ reads where the register was.
    assert!(text.contains("*(uint8_t*)(a0 - 1) != *(uint8_t*)(a1 - 1)"), "{text}");
    assert!(text.contains("*(uint8_t*)(a0 - 1) == 0") || text.contains("*(uint8_t*)(a0 - 1) != 0"), "{text}");
}

/// A load or store at a fixed address nothing names is typed by its size: the SE ROM's start-up
/// once read `*(uint64_t*)0x12f = d7;` for a byte store.
#[test]
fn fixed_address_accesses_are_typed_by_their_size() {
    // move.b d7,$12f.w; move.w d0,$cf0.w; move.l a6,$cfc.w; move.l $cfc.w,d1; rts
    let bytes: Vec<u8> = vec![0x11, 0xc7, 0x01, 0x2f, 0x31, 0xc0, 0x0c, 0xf0, 0x21, 0xce, 0x0c, 0xfc, 0x22, 0x38, 0x0c, 0xfc, 0x4e, 0x75];
    let img = crate::Image::raw(bytes.into(), craft_anything_formats::Arch::M68k, 0x1000);
    let prog = crate::Program::analyze(&img, &crate::Limits::default(), &crate::NoControl).unwrap();
    let f = prog.functions.get(&0x1000).expect("the function");
    let text = crate::pseudo::lift(&img, &prog, f, &|_| None).text;
    for want in ["*(uint8_t*)0x12f = d7;", "*(uint16_t*)0xcf0 = d0;", "*(uint32_t*)0xcfc = a6;", "d1 = *(uint32_t*)0xcfc;"] {
        assert!(
            text.contains(want),
            "{want:?} in:
{text}"
        );
    }
}

/// A Mac application reads and writes the system's low-memory globals at fixed addresses: they
/// read by name (`$904.w` is CurrentA5).
#[test]
fn mac_low_memory_globals_read_by_name() {
    use std::sync::Arc;
    // move.l $904.w,d0; move.w d0,$a5e.w; move.l $a50.w,$14(a0); rts
    let code: &[u8] = &[0, 0, 0, 1, 0x20, 0x38, 0x09, 0x04, 0x31, 0xc0, 0x0a, 0x5e, 0x21, 0x78, 0x0a, 0x50, 0x00, 0x14, 0x4e, 0x75];
    let fork = craft_anything_testkit::mac::resource_fork(&[(b"CODE", 1, code)]);
    let img = crate::Image::parse(Arc::from(fork)).unwrap();
    let prog = crate::Program::analyze(&img, &crate::Limits::default(), &crate::NoControl).unwrap();
    let f = prog.functions.get(&0x10000).expect("the function");
    let text = crate::pseudo::lift(&img, &prog, f, &|_| None).text;
    assert!(text.contains("d0 = CurrentA5;") && text.contains("ResLoad = d0;"), "{text}");
    // A copy from a global goes to where the instruction stores, not back to the global.
    assert!(text.contains("*(uint32_t*)(a0 + 0x14) = TopMapHndl;"), "{text}");
}

/// A Mac application calls a routine in another segment with `jsr d16(a5)`: with the loader's
/// jump table, that's a direct call to the routine.
#[test]
fn a_jump_table_call_through_a5_is_a_call_to_the_routine() {
    let mut bin = craft_anything_formats::Binary::raw(craft_anything_formats::Arch::M68k, 0x10000, 4, 0);
    bin.details = serde_json::json!({ "a5_jump_table": [[34, 0x20000]] });
    let img = crate::Image::from_binary(vec![0x4e, 0xad, 0x00, 0x22].into(), bin); // jsr $22(a5)
    assert_eq!(img.decode(0x10000, true).unwrap().flow, Flow::Call { target: 0x20000 });
    // Another displacement is still a call through the register.
    let mut bin = craft_anything_formats::Binary::raw(craft_anything_formats::Arch::M68k, 0x10000, 4, 0);
    bin.details = serde_json::json!({ "a5_jump_table": [[42, 0x20000]] });
    let img = crate::Image::from_binary(vec![0x4e, 0xad, 0x00, 0x22].into(), bin);
    assert_eq!(img.decode(0x10000, true).unwrap().flow, Flow::IndirectCall { slot: None });
}

/// Every trap Inside Macintosh III and V list is named, keyed without its flag bits; the table is
/// sorted with one name a number, and where the hand-checked names cover a trap too they agree.
#[test]
fn every_listed_mac_trap_is_named() {
    use super::{MAC_TRAPS, later_trap_name, trap_key, trap_name};
    assert!(MAC_TRAPS.len() >= 600, "{}", MAC_TRAPS.len());
    assert!(MAC_TRAPS.windows(2).all(|w| w[0].0 < w[1].0), "sorted, one entry a number");
    assert!(MAC_TRAPS.iter().all(|(k, n)| trap_key(*k) == *k && n.chars().next().is_some_and(|c| c.is_ascii_uppercase())));
    for (word, name) in [
        (0xa86e, "InitGraf"),
        (0xac6e, "InitGraf"),
        (0xa9f0, "LoadSeg"),
        (0xa11e, "NewPtr"),
        (0xa51e, "NewPtr"),
        (0xa122, "NewHandle"),
        (0xa9a0, "GetResource"),
        (0xa9f4, "ExitToShell"),
        (0xaa00, "OpenCPort"),
        (0xa947, "SetItem"),
    ] {
        assert_eq!(trap_name(word), Some(name), "{word:#06x}");
    }
    let mut overlap = 0;
    for word in 0xa000u16..=0xafff {
        if let (Ok(at), Some(hand)) = (MAC_TRAPS.binary_search_by_key(&trap_key(word), |(k, _)| *k), later_trap_name(word)) {
            overlap += 1;
            assert_eq!(MAC_TRAPS[at].1, hand, "{word:#06x}");
        }
    }
    assert!(overlap > 30, "the hand-checked names were compared: {overlap}");
    assert_eq!(trap_name(0xa860), Some("WaitNextEvent"), "a later trap, from the hand-checked names");
}

/// A straight listing of part of a file of 68k code, one instruction after another (a table of
/// handlers, which no flow reaches one by one): CRAFT_ANYTHING_M68K_FILE names the file,
/// CRAFT_ANYTHING_M68K_RANGE the range (`0x200-0xa00`); with CRAFT_ANYTHING_M68K_STRIDE (`8`), each
/// stride-sized entry is listed from its own start, on one line.
#[test]
#[ignore = "set CRAFT_ANYTHING_M68K_FILE and CRAFT_ANYTHING_M68K_RANGE"]
fn live_m68k_linear_listing() {
    let bytes = std::fs::read(std::env::var("CRAFT_ANYTHING_M68K_FILE").expect("file")).unwrap();
    let range = std::env::var("CRAFT_ANYTHING_M68K_RANGE").expect("range");
    let (from, to) = range.split_once('-').unwrap();
    let hex = |s: &str| usize::from_str_radix(s.trim_start_matches("0x"), 16).unwrap();
    let (mut at, end) = (hex(from), hex(to).min(bytes.len()));
    if let Ok(stride) = std::env::var("CRAFT_ANYTHING_M68K_STRIDE").map(|s| s.parse::<usize>().unwrap()) {
        while at < end {
            let (mut p, mut line) = (at, String::new());
            while p < at + stride {
                let Some(i) = crate::m68k::decode(&bytes[p..], p as u64, true) else { break };
                line += &format!("{}; ", i.text());
                p += usize::from(i.len.max(2));
            }
            println!("{:6x} {:02x}  {line}", at, (at - hex(from)) / stride);
            at += stride;
        }
        return;
    }
    while at < end {
        match crate::m68k::decode(&bytes[at..], at as u64, true) {
            Some(i) => {
                println!("{at:6x}  {}", i.text());
                at += usize::from(i.len.max(2));
            }
            None => {
                println!("{at:6x}  dc.w ${:04x}", u16::from_be_bytes([bytes[at], bytes[at + 1]]));
                at += 2;
            }
        }
    }
}

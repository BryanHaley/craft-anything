//! Running a function's P-code does what the processor does, for every processor.

use craft_anything_decompile::pcode::{Lifter, processor};
use craft_anything_decompile::run::{Machine, Stop};
use unicorn_engine::{Arch, Mode, Prot, RegisterARM, RegisterARM64, RegisterM68K, RegisterMIPS, RegisterPPC, RegisterX86, Unicorn};

const CODE: u64 = 0x10000;
const STACK: u64 = 0x20000;
const DATA: u64 = 0x30000;
const SIZE: u64 = 0x10000;
/// Where a function returns to.
const END: u64 = CODE + 0xf000;
/// What each function gets to work on.
const NUMBERS: [u32; 12] = [0x0009_1234, 0xffff_fff0, 7, 0x8000_0000, 0x7fff_ffff, 0, 42, 0xdead_beef, 0x0102_0304, 0xffff_ffff, 1, 0x00ff_0000];

/// How a processor is set up: general registers by both sides' names, and where arguments go.
struct Setup {
    name: &'static str,
    arch: Arch,
    mode: Mode,
    model: Option<i32>,
    registers: Vec<(i32, String)>,
    stack: usize,
    /// The registers arguments go in, by place in `registers`; none when they're on the stack.
    arguments: Vec<usize>,
    /// The register a return address goes in; none when it's on the stack.
    link: Option<usize>,
}

fn numbered(first: i32, n: i32, name: &str) -> Vec<(i32, String)> {
    (0..n).map(|k| (first + k, format!("{name}{k}"))).collect()
}

fn setups() -> Vec<Setup> {
    let x86 = |v: &[(RegisterX86, &str)]| v.iter().map(|(r, n)| (*r as i32, (*n).to_string())).collect::<Vec<_>>();
    use RegisterX86 as X;
    let small = x86(&[(X::EAX, "EAX"), (X::ECX, "ECX"), (X::EDX, "EDX"), (X::EBX, "EBX"), (X::ESP, "ESP"), (X::EBP, "EBP"), (X::ESI, "ESI"), (X::EDI, "EDI")]);
    let large = x86(&[
        (X::RAX, "RAX"),
        (X::RCX, "RCX"),
        (X::RDX, "RDX"),
        (X::RBX, "RBX"),
        (X::RSP, "RSP"),
        (X::RBP, "RBP"),
        (X::RSI, "RSI"),
        (X::RDI, "RDI"),
        (X::R8, "R8"),
        (X::R9, "R9"),
        (X::R10, "R10"),
        (X::R11, "R11"),
    ]);
    let mut arm = numbered(RegisterARM::R0 as i32, 13, "r");
    arm.extend([(RegisterARM::SP as i32, "sp".to_string()), (RegisterARM::LR as i32, "lr".to_string())]);
    let mut arm64 = numbered(RegisterARM64::X0 as i32, 29, "x");
    arm64.extend([(RegisterARM64::X30 as i32, "x30".to_string()), (RegisterARM64::SP as i32, "sp".to_string())]);
    let mut powerpc = numbered(RegisterPPC::R0 as i32, 32, "r");
    powerpc.push((RegisterPPC::LR as i32, "LR".to_string()));
    let mut m68k = numbered(RegisterM68K::D0 as i32, 8, "D");
    m68k.extend(numbered(RegisterM68K::A0 as i32, 7, "A"));
    m68k.push((RegisterM68K::A7 as i32, "SP".to_string()));
    let names = "at v0 v1 a0 a1 a2 a3 t0 t1 t2 t3 t4 t5 t6 t7 s0 s1 s2 s3 s4 s5 s6 s7 t8 t9 k0 k1 gp sp s8 ra";
    let mips = names.split(' ').enumerate().map(|(k, n)| (RegisterMIPS::R0 as i32 + 1 + k as i32, n.to_string())).collect();
    let setup = |name, arch, mode, registers, stack, arguments: &[usize], link| Setup {
        name,
        arch,
        mode,
        model: None,
        registers,
        stack,
        arguments: arguments.to_vec(),
        link,
    };
    vec![
        setup("x86", Arch::X86, Mode::MODE_32, small, 4, &[], None),
        setup("x64", Arch::X86, Mode::MODE_64, large, 4, &[7, 6, 2], None),
        setup("arm", Arch::ARM, Mode::ARM, arm.clone(), 13, &[0, 1, 2], Some(14)),
        setup("thumb", Arch::ARM, Mode::THUMB, arm, 13, &[0, 1, 2], Some(14)),
        setup("arm64", Arch::ARM64, Mode::ARM, arm64, 30, &[0, 1, 2], Some(29)),
        setup("powerpc", Arch::PPC, Mode::PPC32 | Mode::BIG_ENDIAN, powerpc, 1, &[3, 4, 5], Some(32)),
        Setup { model: Some(2), ..setup("68k", Arch::M68K, Mode::BIG_ENDIAN, m68k, 15, &[], None) },
        setup("mips", Arch::MIPS, Mode::MIPS32 | Mode::BIG_ENDIAN, mips, 28, &[3, 4, 5], Some(30)),
    ]
}

/// The arguments to try each function with.
fn arguments(name: &str) -> Vec<Vec<u64>> {
    let (p, q) = (DATA + 0x100, DATA + 0x400);
    match name {
        "gcd" => vec![vec![48, 36], vec![1071, 462], vec![5, 1], vec![17, 17]],
        "limit" => vec![vec![0x7fff_fff0, 0x20], vec![0x8000_0001, 0xffff_fff0], vec![5, 0xffff_fffe]],
        "mix" => vec![vec![0x1234_5678, 7], vec![0xdead_beef, 0xffff_ffff], vec![0x80, 0]],
        "checksum" => vec![vec![p, 0], vec![p, 9], vec![p, 33]],
        "length" => vec![vec![q]],
        "order" => vec![vec![p, 0], vec![p, 1], vec![p, 12]],
        "join" => vec![vec![p, q, 11]],
        _ => NUMBERS.iter().map(|n| vec![u64::from(*n)]).collect(),
    }
}

/// The register that says where the emulator is.
fn counter(s: &Setup) -> i32 {
    match s.arch {
        Arch::X86 if s.name == "x64" => RegisterX86::RIP as i32,
        Arch::X86 => RegisterX86::EIP as i32,
        Arch::ARM => RegisterARM::PC as i32,
        Arch::ARM64 => RegisterARM64::PC as i32,
        Arch::PPC => RegisterPPC::PC as i32,
        Arch::M68K => RegisterM68K::PC as i32,
        _ => RegisterMIPS::PC as i32,
    }
}

/// The registers and the data after a run in the emulator, or its own reason for stopping.
fn emulated(s: &Setup, memory: &[(u64, Vec<u8>)], at: u64, registers: &[u64]) -> (Vec<u64>, Vec<u8>) {
    let mut uc = Unicorn::new(s.arch, s.mode).expect("the emulator has the processor");
    if let Some(m) = s.model {
        uc.ctl_set_cpu_model(m).expect("a processor model");
    }
    for (a, b) in memory {
        uc.mem_map(*a, SIZE, Prot::ALL).expect("room");
        uc.mem_write(*a, b).expect("a write");
    }
    for ((r, _), v) in s.registers.iter().zip(registers) {
        uc.reg_write(*r, *v).expect("a register");
    }
    let start = if s.name == "thumb" { at | 1 } else { at };
    uc.emu_start(start, END, 0, 100_000).unwrap_or_else(|e| panic!("{} at {at:x}: {e:?}", s.name));
    assert_eq!(uc.reg_read(counter(s)).expect("an address") & !1, END, "{} at {at:x} never returns", s.name);
    let mut data = vec![0; SIZE as usize];
    uc.mem_read(DATA, &mut data).expect("a read");
    (s.registers.iter().map(|(r, _)| uc.reg_read(*r).expect("a register")).collect(), data)
}

/// The same from P-code.
fn lifted(s: &Setup, lifter: &Lifter, memory: &[(u64, Vec<u8>)], at: u64, registers: &[u64]) -> (Vec<u64>, Vec<u8>) {
    let mut m = Machine::new(lifter.processor.big_endian);
    for (a, b) in memory {
        for (k, v) in b.iter().enumerate() {
            m.memory.insert(a + k as u64, *v);
        }
    }
    let places: Vec<_> = s.registers.iter().map(|(_, n)| lifter.register(n).unwrap_or_else(|| panic!("{}: no register {n}", s.name))).collect();
    for (p, v) in places.iter().zip(registers) {
        m.write(*p, u128::from(*v));
    }
    assert_eq!(m.run(lifter, at, END, 100_000), Stop::There, "{} at {at:x}", s.name);
    let data = (0..SIZE).map(|k| m.memory.get(&(DATA + k)).copied().unwrap_or(0)).collect();
    (places.iter().map(|p| m.read(*p) as u64).collect(), data)
}

#[test]
fn p_code_does_what_the_processor_does() {
    let list = include_str!("../data/functions.txt");
    for s in setups() {
        let lifter = Lifter::new(processor(s.name).expect("a definition")).expect("a lifter");
        let (word, big) = (lifter.processor.word, lifter.processor.big_endian);
        let functions: Vec<(&str, Vec<u8>)> = list
            .lines()
            .filter_map(|l| {
                let (p, rest) = l.split_once(' ')?;
                let (name, hex) = rest.split_once(' ')?;
                (p == s.name).then(|| (name, (0..hex.len() / 2).filter_map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()).collect()))
            })
            .collect();
        assert!(functions.len() >= 10, "{}: {} functions", s.name, functions.len());
        let mut code = Vec::new();
        let mut starts = Vec::new();
        for (_, b) in &functions {
            code.resize(code.len().next_multiple_of(16), 0);
            starts.push(CODE + code.len() as u64);
            code.extend(b);
        }
        // Nothing the functions read is the same byte after byte.
        let data: Vec<u8> = (0..0x800u32).map(|k| if k == 0x431 { 0 } else { (k.wrapping_mul(167) ^ (k >> 3)) as u8 | 1 }).collect();
        let mut runs = 0;
        for ((name, _), at) in functions.iter().zip(&starts) {
            for args in arguments(name) {
                let mut registers: Vec<u64> = (0..s.registers.len() as u64).map(|k| 0x1111 * (k + 1)).collect();
                let mut stack = vec![0u8; 0x8100];
                registers[s.stack] = STACK + 0x8000;
                let mut words = Vec::new();
                match s.link {
                    Some(l) => registers[l] = if s.name == "thumb" { END | 1 } else { END },
                    None => words.push(END),
                }
                if s.arguments.is_empty() {
                    words.extend(&args)
                } else {
                    s.arguments.iter().zip(&args).for_each(|(r, a)| registers[*r] = *a)
                }
                for (k, w) in words.iter().enumerate() {
                    let n = word as usize;
                    let b = if big { w.to_be_bytes()[8 - n..].to_vec() } else { w.to_le_bytes()[..n].to_vec() };
                    stack[0x8000 + k * n..0x8000 + (k + 1) * n].copy_from_slice(&b);
                }
                let memory = [(CODE, code.clone()), (STACK, stack), (DATA, data.clone())];
                let real = emulated(&s, &memory, *at, &registers);
                let ours = lifted(&s, &lifter, &memory, *at, &registers);
                let names: Vec<&String> = s.registers.iter().map(|r| &r.1).collect();
                for ((n, a), b) in names.iter().zip(&real.0).zip(&ours.0) {
                    assert_eq!(a, b, "{} {name}({args:x?}): {n} is {a:x}, P-code has {b:x}", s.name);
                }
                assert!(real.1 == ours.1, "{} {name}({args:x?}): what's in memory differs", s.name);
                runs += 1;
            }
        }
        println!("{}: {} functions agree with the emulator in {runs} runs", s.name, functions.len());
    }
}

/// Other code at an address already read is read again.
#[test]
fn what_was_there_before_is_forgotten() {
    let l = Lifter::new(processor("x86").expect("x86")).expect("a lifter");
    // ret; then push ebx.
    let first = l.lift(&[0xc3], 0x1000).expect("an instruction").0;
    let second = l.lift(&[0x53], 0x1000).expect("an instruction").0;
    assert_ne!(first.last().map(|o| o.code), second.last().map(|o| o.code));
}

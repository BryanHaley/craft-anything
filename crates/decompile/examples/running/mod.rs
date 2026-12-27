//! Whether what was made for a function does what the original does: both are run in an emulator
//! from the same registers and memory, and what they call, write and give back is compared. Other
//! functions aren't run; each call gives a number back that depends only on how many there were.

use craft_anything_decompile::any::Any;
use craft_anything_decompile::front::Taken;
use craft_anything_decompile::helpers::{before_rules, helper};
use craft_anything_decompile::laid::Laid;
use craft_anything_decompile::score::address_in;
use craft_anything_decompile::shape::Gives;
use std::cell::RefCell;
use std::collections::BTreeMap;
use unicorn_engine::{Arch, HookType, Mode, Prot, RegisterARM, RegisterARM64, RegisterM68K, RegisterMIPS, RegisterPPC, RegisterX86, Unicorn};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Same,
    /// The first thing that wasn't the same.
    Different(String),
    /// The same but where things that different arguments point to lie over each other, which a
    /// compiler that goes by types takes to be impossible.
    Overlap(String),
    /// No run got to the end, so there was nothing to compare.
    Unknown,
}

const PAGE: u64 = 0x1000;
/// Where things are that no object has.
#[derive(Clone, Copy)]
struct Room {
    beside: u32,
    scratch: u64,
    size: u64,
    stack: u64,
    stack_size: u64,
    /// Where both go back to.
    end: u64,
    /// The bits of an address that count.
    bits: u64,
}

const WIDE: Room = Room { beside: BESIDE, scratch: 0x2000_0000, size: 0x2_0000, stack: 0x3000_0000, stack_size: 0x10_0000, end: 0x1000_0000, bits: u64::MAX };
/// All in one segment: the original in its first half.
const SEGMENT: Room = Room { beside: 0x8000, scratch: 0xc000, size: 0x2000, stack: 0xe000, stack_size: 0x1800, end: 0xf800, bits: 0xffff };

/// Where the made object is put, past the original's addresses and near enough for any call.
const BESIDE: u32 = 0x0100_0000;
const TRIALS: u64 = 6;
/// Small numbers are addresses too, where nothing else is there.
const LOW: u64 = 0x1_0000;

struct Machine {
    arch: Arch,
    mode: Mode,
    pc: i32,
    sp: i32,
    /// Where the way back is, when not on the stack.
    link: Option<i32>,
    arguments: Vec<i32>,
    result: i32,
    /// The small-data register.
    small: Option<i32>,
    word: u64,
    big: bool,
    /// Where the upper half of a result of two words is.
    upper: Option<i32>,
    room: Room,
}

fn machine(l: &Laid, thumb: bool, convention: &str) -> Option<Machine> {
    use RegisterX86 as X;
    let m = |arch, mode, pc, sp, link, arguments: Vec<i32>, result| Machine {
        arch,
        mode,
        pc,
        sp,
        link,
        arguments,
        result,
        small: None,
        word: 4,
        big: false,
        upper: None,
        room: WIDE,
    };
    let run = |a: i32, n: i32| (a..a + n).collect::<Vec<_>>();
    Some(match l.processor {
        "x86" if convention == "x86-watcom" => {
            let given = [X::EAX, X::EDX, X::EBX, X::ECX].map(|r| r as i32);
            m(Arch::X86, Mode::MODE_32, X::EIP as i32, X::ESP as i32, None, given.to_vec(), X::EAX as i32)
        }
        "x86" => m(Arch::X86, Mode::MODE_32, X::EIP as i32, X::ESP as i32, None, Vec::new(), X::EAX as i32),
        "x86-16" => {
            let ax = m(Arch::X86, Mode::MODE_16, X::IP as i32, X::SP as i32, None, Vec::new(), X::AX as i32);
            Machine { word: 2, upper: Some(X::DX as i32), room: SEGMENT, ..ax }
        }
        "x64" => {
            let regs = if l.coff { vec![X::RCX, X::RDX, X::R8, X::R9] } else { vec![X::RDI, X::RSI, X::RDX, X::RCX, X::R8, X::R9] };
            let regs = regs.into_iter().map(|r| r as i32).collect();
            Machine { word: 8, ..m(Arch::X86, Mode::MODE_64, X::RIP as i32, X::RSP as i32, None, regs, X::RAX as i32) }
        }
        "arm" => {
            use RegisterARM as R;
            m(Arch::ARM, if thumb { Mode::THUMB } else { Mode::ARM }, R::PC as i32, R::SP as i32, Some(R::LR as i32), run(R::R0 as i32, 4), R::R0 as i32)
        }
        "arm64" => {
            use RegisterARM64 as R;
            Machine { word: 8, ..m(Arch::ARM64, Mode::ARM, R::PC as i32, R::SP as i32, Some(R::X30 as i32), run(R::X0 as i32, 8), R::X0 as i32) }
        }
        "powerpc" => {
            use RegisterPPC as R;
            let small = Some(R::R0 as i32 + 13);
            Machine {
                big: true,
                small,
                ..m(Arch::PPC, Mode::PPC32 | Mode::BIG_ENDIAN, R::PC as i32, R::R0 as i32 + 1, Some(R::LR as i32), run(R::R0 as i32 + 3, 8), R::R0 as i32 + 3)
            }
        }
        "68k" => {
            use RegisterM68K as R;
            Machine { big: true, ..m(Arch::M68K, Mode::BIG_ENDIAN, R::PC as i32, R::A7 as i32, None, Vec::new(), R::D0 as i32) }
        }
        "mips" | "mipsel" => {
            use RegisterMIPS as R;
            let (r, big) = (R::R0 as i32, l.processor == "mips");
            let mode = if big { Mode::MIPS32 | Mode::BIG_ENDIAN } else { Mode::MIPS32 };
            Machine { big, small: Some(r + 28), ..m(Arch::MIPS, mode, R::PC as i32, r + 29, Some(r + 31), run(r + 4, 4), r + 2) }
        }
        _ => return None,
    })
}

/// What the hook on each instruction keeps.
/// A function called, and what it was given: each as it is, and as what's there when it leads to a
/// constant.
type Called = (u32, Vec<(u64, u64)>);

#[derive(Default)]
struct Seen {
    calls: Vec<Called>,
    /// For each call through a pointer, what's in the registers for the arguments after the first:
    /// nothing says how many of those are arguments.
    handed: Vec<Vec<u64>>,
    steps: u64,
    /// It called something that never comes back.
    over: bool,
    /// The address nothing is at that it read or wrote.
    astray: Option<u64>,
}

struct Outcome {
    finished: bool,
    /// Where and how it stopped otherwise.
    stopped: String,
    calls: Vec<Called>,
    handed: Vec<Vec<u64>>,
    result: u64,
    memory: Vec<u8>,
}

/// What's at an address in a file's sections, up to a zero or eight bytes: the made file has texts
/// and numbers of its own at other addresses.
fn held(sections: &[(u32, Vec<u8>)], v: u64) -> Option<Vec<u8>> {
    let v = u32::try_from(v).ok()?;
    let (at, b) = sections.iter().find(|(at, b)| v >= *at && v - at < b.len() as u32)?;
    let b = &b[(v - at) as usize..];
    Some(b[..b.iter().position(|c| *c == 0).map_or(b.len(), |n| n + 1).min(8)].to_vec())
}

/// Whether two numbers are the same, or lead to the same in the original and in what was made.
fn alike(old: &[(u32, Vec<u8>)], new: &[(u32, Vec<u8>)], a: u64, b: u64) -> bool {
    a == b || held(new, b).is_some_and(|n| held(old, a) == Some(n))
}

/// Stands for what isn't looked at.
const ANY: u64 = u64::MAX;

/// The text at an address, or the first bytes there, as one number that stands for it.
fn said(uc: &Unicorn<'_, Seen>, at: u64) -> u64 {
    let b = uc.mem_read_as_vec(at, 64).or_else(|_| uc.mem_read_as_vec(at, 8)).unwrap_or_default();
    let text = b.iter().position(|c| *c == 0).unwrap_or(8.min(b.len()));
    b[..text.max(1).min(b.len())].iter().fold(0x1_0000_0000 | 0x811c_9dc5, |h, c| (h ^ u64::from(*c)).wrapping_mul(0x0100_0193) | 1 << 40)
}

/// Numbers that look random and are the same every time.
fn next(x: &mut u64) -> u64 {
    *x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
    *x >> 24
}

fn page(a: u64) -> u64 {
    a & !(PAGE - 1)
}

/// Memory everything is found in: small numbers, and addresses in it. With `apart` nothing starts
/// within a small structure that starts elsewhere.
fn scratch(m: &Machine, trial: u64, apart: bool) -> Vec<u8> {
    let Room { scratch, size, .. } = m.room;
    let mut seed = 0x1234_5678 ^ trial.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let each = if apart { 256 } else { 16 };
    let mut out = Vec::new();
    while (out.len() as u64) < size {
        let r = next(&mut seed);
        let v = match r % 4 {
            0 | 1 => scratch + size / 4 + (r >> 8) % (size / 2) / each * each,
            2 => (r >> 8) % 9,
            _ => (r >> 8) & 0xffff,
        };
        let b = v.to_le_bytes();
        let mut b = b[..m.word as usize].to_vec();
        if m.big {
            b.reverse();
        }
        out.extend(b);
    }
    out
}

/// The addresses of the made object's functions, with the original each was made from.
type Copies = BTreeMap<u64, u64>;

fn run(any: &Any, (made, copies): (&[(u32, Vec<u8>)], &Copies), start: u32, m: &Machine, thumb: bool, (trial, apart): (u64, bool)) -> Option<Outcome> {
    let mut uc = Unicorn::new_with_data(m.arch, m.mode, Seen::default()).ok()?;
    let Room { scratch: memory_at, size: memory_size, stack, stack_size, end, bits, .. } = m.room;
    let one = bits != u64::MAX;
    let start = (u64::from(start) & bits) as u32;
    let sections = &any.laid.image.sections;
    let last = sections.iter().map(|s| s.va + s.size).max()?;
    let base = page(u64::from(sections.iter().map(|s| s.va).min()?));
    if one {
        // Each has to fit in its part of the segment.
        let fits = |a: u32, n: u32, from: u64, to: u64| (u64::from(a) & bits) >= from && (u64::from(a) & bits) + u64::from(n) <= to && a >> 16 == last >> 16;
        let theirs = made.iter().all(|s| fits(s.0, s.1.len() as u32, u64::from(m.room.beside), memory_at));
        if !theirs || !sections.iter().all(|s| fits(s.va, s.size, 0, u64::from(m.room.beside))) {
            return None;
        }
        uc.mem_map(0, bits + 1, Prot::ALL).ok()?;
    } else {
        uc.mem_map(base, page(u64::from(last) + 2 * PAGE) - base, Prot::ALL).ok()?;
        if base >= LOW + PAGE && m.link.is_some() {
            uc.mem_map(0, LOW, Prot::ALL).ok()?;
            // What a loader keeps in front of a program leads somewhere.
            uc.mem_map(base - PAGE, PAGE, Prot::ALL).ok()?;
            let there = (memory_at + memory_size / 2) as u32;
            let there = if m.big { there.to_be_bytes() } else { there.to_le_bytes() };
            uc.mem_write(base - PAGE, &there.repeat(PAGE as usize / 4)).ok()?;
        }
    }
    for s in sections {
        let b = any.laid.image.data.get(s.offset as usize..(s.offset + s.raw) as usize)?;
        uc.mem_write(u64::from(s.va) & bits, b).ok()?;
    }
    if let (Some(a), Some(z)) = (made.iter().map(|s| s.0).min(), made.iter().map(|s| s.0 + s.1.len() as u32).max()) {
        let a = page(u64::from(a));
        if !one {
            uc.mem_map(a, page(u64::from(z) + 2 * PAGE) - a, Prot::ALL).ok()?;
        }
        for (at, b) in made {
            uc.mem_write(u64::from(*at) & bits, b).ok()?;
        }
    }
    for (a, n) in [(memory_at, memory_size), (stack, stack_size), (end, PAGE)].into_iter().filter(|_| !one) {
        uc.mem_map(a, n, Prot::ALL).ok()?;
    }
    uc.mem_write(memory_at, &scratch(m, trial, apart)).ok()?;
    // Arguments: addresses first, as most functions take one, then small numbers too.
    let mut seed = trial.wrapping_mul(77) + 5;
    let mut argument = |k: u64| {
        let r = next(&mut seed);
        if k == 0 || !(r + trial).is_multiple_of(3) {
            memory_at + if apart { 0 } else { memory_size / 4 } + memory_size / 128 * k
        } else {
            r % (4 << (if one { trial } else { 3 * trial.min(4) }))
        }
    };
    let sp = stack + stack_size - stack_size / 64;
    let number = |v: u64| {
        let b = v.to_le_bytes();
        let mut b = b[..m.word as usize].to_vec();
        if m.big {
            b.reverse();
        }
        b
    };
    for k in 0..16u64 {
        let v = argument(k);
        if let Some(r) = m.arguments.get(k as usize) {
            uc.reg_write(*r, v).ok()?;
        }
        uc.mem_write(sp + m.word * (k + 1), &number(v)).ok()?;
    }
    if m.arch == Arch::X86 && m.word == 4 {
        // Any of these may hold an argument, by a convention or the compiler's choice.
        use RegisterX86 as X;
        for (k, r) in [X::ECX, X::EDX, X::EAX, X::EBX, X::ESI, X::EDI].into_iter().enumerate() {
            uc.reg_write(r as i32, argument(16 + k as u64)).ok()?;
        }
        // A slot a loader fills in leads to itself, which is where the call is seen.
        for a in any.laid.missing.iter().filter(|m| m.1.starts_with("__imp_")).map(|m| u64::from(*m.0)) {
            uc.mem_write(a, &number(a)).ok()?;
        }
    }
    uc.reg_write(m.sp, sp).ok()?;
    uc.mem_write(sp, &number(end)).ok()?;
    if let Some(l) = m.link {
        uc.reg_write(l, end).ok()?;
    }
    if let Some(r) = m.small {
        uc.reg_write(r, u64::from(any.laid.gp)).ok()?;
    }
    if m.arch == Arch::MIPS {
        // Position-independent code is entered with its own address here.
        uc.reg_write(RegisterMIPS::R0 as i32 + 25, u64::from(start)).ok()?;
    }
    // What a compiler calls for arithmetic it has no instruction for does what it does, where its code is there.
    let sums = |n: &str| helper(n).or_else(|| before_rules(n)).is_some();
    let there = |a: u32| sections.iter().any(|s| s.code && s.name != "outside" && (s.va..s.va + s.raw).contains(&a));
    let missing = || any.laid.missing.iter().filter(|(a, n)| !(there(**a) && sums(n))).map(|(a, _)| *a);
    let functions: std::collections::BTreeSet<u64> =
        any.laid.functions.iter().filter(|f| !sums(&f.name)).map(|f| f.at).chain(missing()).map(|a| u64::from(a) & bits).collect();
    let (pc, sp_register, link, result, word, big, arguments) = (m.pc, m.sp, m.link, m.result, m.word, m.big, m.arguments.clone());
    let known = || any.laid.functions.iter().map(|f| f.at).chain(any.laid.missing.keys().copied()).map(|f| ((u64::from(f) & bits) as u32, f));
    let counts: std::collections::BTreeMap<u32, Vec<Taken>> = known().map(|(at, f)| (at, any.takes(f))).collect();
    let others: Vec<(i32, u64)> = match m.arch {
        Arch::MIPS => vec![(m.result + 1, 3), (RegisterMIPS::F0 as i32, 0x3ff8_0000), (RegisterMIPS::F1 as i32, 0x3ff8_0000)],
        Arch::ARM | Arch::ARM64 | Arch::PPC => vec![(m.result + 1, 3)],
        _ => Vec::new(),
    };
    let beside: std::collections::BTreeMap<u32, (u32, (bool, bool))> = known().map(|(at, f)| (at, (any.pops(f), any.registers(f)))).collect();
    let odd = u64::from(thumb);
    // A copy of whole words is a copy too, and which one is called is for the compiler to say.
    let named = || any.laid.functions.iter().map(|f| (f.at, f.name.as_str())).chain(any.laid.missing.iter().map(|(a, n)| (*a, n.as_str())));
    let plain = |n: &str| named().find(|f| f.1 == n).map(|f| f.0);
    let words = named().filter_map(|(a, n)| Some(((u64::from(a) & bits) as u32, plain(n.strip_suffix("_w")?)?)));
    let same: std::collections::BTreeMap<u32, u32> = words.collect();
    // Where the function's caller's part of the stack starts.
    let top = sp;
    // Where numbers and text that never change are kept, in both objects.
    let own = sections
        .iter()
        .filter(|s| (!s.writable || one) && !s.code && s.name != "outside")
        .map(|s| (u64::from(s.va) & bits, (u64::from(s.va) & bits) + u64::from(s.size)));
    let theirs =
        made.iter().filter(|s| u64::from(s.0) & bits != page(u64::from(start))).map(|s| (u64::from(s.0) & bits, (u64::from(s.0) & bits) + s.1.len() as u64));
    let constants: Vec<(u64, u64)> = own.chain(theirs).collect();
    let never: std::collections::BTreeSet<u64> = any.program.never.iter().map(|a| u64::from(*a) & bits).collect();
    let copies = copies.clone();
    uc.add_code_hook(1, 0, move |uc, at, _| {
        uc.get_data_mut().steps += 1;
        let at = copies.get(&at).copied().unwrap_or(at);
        let read = |uc: &Unicorn<'_, Seen>, a: u64| {
            let mut b = uc.mem_read_as_vec(a, word as usize).unwrap_or_default();
            if big {
                b.reverse();
            }
            b.iter().rev().fold(0u64, |v, x| v << 8 | u64::from(*x))
        };
        // Code never runs in these: something there was called through a pointer.
        let led = (memory_at..memory_at + memory_size).contains(&at);
        let pointer = link.is_some() && !one && (led || at < LOW.min(base));
        if uc.get_data().steps == 1 || !pointer && !led && !functions.contains(&at) {
            return;
        }
        let sp = uc.reg_read(sp_register).unwrap_or(0);
        let back = link.map_or_else(|| read(uc, sp), |l| uc.reg_read(l).unwrap_or(0));
        // A loop back to the first instruction isn't a call.
        if at == u64::from(start) && back == end {
            return;
        }
        let (pops, (ecx, edx)) = beside.get(&(at as u32)).copied().unwrap_or_default();
        let word_at = |t: &Taken| match t {
            Taken::Register(k) => arguments.get(*k).map_or(0, |r| uc.reg_read(*r).unwrap_or(0)),
            Taken::Stack(k) => read(uc, sp.wrapping_add_signed(i64::from(*k))),
        };
        let register = |r: &i32| uc.reg_read(*r).unwrap_or(0);
        // The function's own address was put in one of them to be called, and isn't an argument.
        let argument = |v: u64| if v & !1 == at { ANY } else { v };
        let more: Vec<u64> = arguments.iter().filter(|_| pointer).map(register).map(argument).collect();
        let mut given: Vec<u64> = counts.get(&(at as u32)).into_iter().flatten().map(|t| word_at(t) & 0xffff_ffff).collect();
        given.extend(more.first());
        for (_, r) in [(ecx, RegisterX86::ECX), (edx, RegisterX86::EDX)].into_iter().filter(|x| x.0) {
            given.push(uc.reg_read(r as i32).unwrap_or(0));
        }
        // A variable of its own is as deep in the stack as the frame is big, which may differ.
        let own = |v: u64| if (sp..top).contains(&v) { stack } else { v };
        let given = given.into_iter().map(own);
        // A constant of the made object's own is somewhere else than the original's: what's there
        // is what counts.
        let given = given.map(|v| (v, if constants.iter().any(|(a, z)| (*a..*z).contains(&v)) { said(uc, v) } else { v })).collect();
        let handed = more.into_iter().skip(1).map(own).collect();
        let d = uc.get_data_mut();
        d.calls.push((same.get(&(at as u32)).copied().unwrap_or(at as u32), given));
        if pointer {
            d.handed.push(handed);
        }
        if never.contains(&at) {
            d.over = true;
            let _ = uc.emu_stop();
            return;
        }
        let gives = match (d.calls.len() as u64 + trial) % 4 {
            0 => 0,
            1 => 1,
            2 => memory_at + memory_size / 2,
            _ => 7,
        };
        let _ = uc.reg_write(result, gives);
        // The other registers for a result: what a function left there is its own business.
        for (r, v) in &others {
            let _ = uc.reg_write(*r, *v);
        }
        if link.is_none() {
            let _ = uc.reg_write(sp_register, sp + word + u64::from(pops));
        }
        let _ = uc.reg_write(pc, back | if back == end { 0 } else { odd });
    })
    .ok()?;
    uc.add_mem_hook(HookType::MEM_INVALID, 1, 0, |uc, _, at, _, _| {
        uc.get_data_mut().astray = Some(at);
        false
    })
    .ok()?;
    let ran = uc.emu_start(u64::from(start) | odd, end, 0, 200_000);
    let over = uc.get_data().over;
    let finished = ran.is_ok() && (over || uc.reg_read(m.pc).is_ok_and(|p| p & !1 == end));
    let stopped = format!("{ran:?} at {:x} after {} steps, looking at {:x?}", uc.reg_read(m.pc).unwrap_or(0), uc.get_data().steps, uc.get_data().astray);
    let mut memory = uc.mem_read_as_vec(memory_at, memory_size as usize).ok()?;
    for s in sections.iter().filter(|s| s.writable && s.name != "outside") {
        memory.extend(uc.mem_read_as_vec(u64::from(s.va) & bits, s.size as usize).ok()?);
    }
    let of = |r: i32| uc.reg_read(r).unwrap_or(0);
    let result = if over { 0 } else { m.upper.map_or_else(|| of(m.result), |r| of(m.result) & 0xffff | (of(r) & 0xffff) << 16) };
    Some(Outcome {
        finished,
        stopped,
        result,
        memory,
        calls: std::mem::take(&mut uc.get_data_mut().calls),
        handed: std::mem::take(&mut uc.get_data_mut().handed),
    })
}

/// Run both, and compare.
pub fn compare(any: &Any, entry: u32, made: &Laid, at: u32) -> Verdict {
    let mut room = if any.laid.image.short { SEGMENT } else { WIDE };
    // Some programs are far from where others are, and a call goes only so far.
    let (first, last) = any.laid.image.sections.iter().fold((u32::MAX, 0), |(a, z), s| (a.min(s.va), z.max(s.va + s.size)));
    let made_at = made.image.sections.iter().filter(|s| s.code).map(|s| s.va).min().unwrap_or(0);
    if !any.laid.image.short && first > 0x4000_0000 {
        room.beside = (last.next_multiple_of(0x10_0000) + 0x10_0000).wrapping_sub(made_at & !0xfff);
    }
    let Some(sections) = any.beside(made, room.beside) else { return Verdict::Unknown };
    let (old, new) = (any.laid.is_thumb(entry), made.is_thumb(at));
    let (Some(a), Some(b)) = (machine(&any.laid, old, any.convention()), machine(made, new, any.convention())) else { return Verdict::Unknown };
    let mask = match any.gives(entry) {
        Gives::Nothing | Gives::Float | Gives::Real(_) => 0,
        // Read as if a word were wider.
        Gives::Long if room.bits == 0xffff => 0xffff_ffff,
        Gives::Int(3..) if room.bits == 0xffff => 0xffff,
        Gives::Int(1) => 0xff,
        Gives::Int(2) => 0xffff,
        Gives::Int(8) => u64::MAX,
        _ => 0xffff_ffff,
    };
    let image = &any.laid.image;
    let old_sections: Vec<(u32, Vec<u8>)> =
        image.sections.iter().filter_map(|s| Some((s.va, image.data.get(s.offset as usize..(s.offset + s.raw) as usize)?.to_vec()))).collect();
    let like = |a: u64, b: u64| alike(&old_sections, &sections, a, b);
    let word = |b: &[u8]| if image.big { b.iter().fold(0, |v, x| v << 8 | u64::from(*x)) } else { b.iter().rev().fold(0, |v, x| v << 8 | u64::from(*x)) };
    let copies: Copies = made
        .functions
        .iter()
        .filter(|f| f.at != at)
        .filter_map(|f| {
            let of = address_in(&f.name).filter(|a| any.laid.functions.iter().any(|g| g.at == *a))?;
            Some((u64::from(f.at.wrapping_add(room.beside)), u64::from(of)))
        })
        .collect();
    let none = Copies::new();
    let each = |t: u64, apart: bool| {
        Some((run(any, (&[], &none), entry, &a, old, (t, apart))?, run(any, (&sections, &copies), at.wrapping_add(room.beside), &b, new, (t, apart))?))
    };
    let stack = room.stack..room.stack + room.stack_size;
    let compared = |apart: bool| compared(&each, apart, mask, &like, &word, &stack);
    match compared(false) {
        Verdict::Different(_) if any.chosen(entry) => Verdict::Unknown,
        // What's in the registers after the first may be left over.
        Verdict::Different(why) if why.starts_with("handed on") => Verdict::Overlap(why),
        Verdict::Different(why) if compared(true) == Verdict::Same => Verdict::Overlap(why),
        v => v,
    }
}

/// Whether two numbers are the same in the two objects.
type Like<'a> = &'a dyn Fn(u64, u64) -> bool;

/// Both of a function's runs with the same numbers, the second time with what's pointed to further apart.
type Each<'a> = &'a dyn Fn(u64, bool) -> Option<(Outcome, Outcome)>;

fn compared(each: Each<'_>, apart: bool, mask: u64, like: Like<'_>, word: &dyn Fn(&[u8]) -> u64, stack: &std::ops::Range<u64>) -> Verdict {
    let mut verdict = Verdict::Unknown;
    for t in 0..TRIALS {
        let Some((x, y)) = each(t, apart) else { continue };
        if !x.finished && !y.finished {
            continue;
        }
        // Variables may be anywhere on the stack, but each place there is one place in the other.
        let places = RefCell::new(BTreeMap::new());
        let like = |a: u64, b: u64| like(a, b) || stack.contains(&a) && stack.contains(&b) && *places.borrow_mut().entry(a).or_insert(b) == b;
        let calls = |o: &Outcome| o.calls.iter().map(|c| c.0).collect::<Vec<_>>();
        let differs = [
            (x.finished != y.finished, "only one gets to its end"),
            (calls(&x) != calls(&y), "calls"),
            (
                x.calls.iter().zip(&y.calls).any(|(p, q)| p.1.iter().zip(&q.1).any(|(a, b)| a.1 != b.1 && a.1 != ANY && b.1 != ANY && !like(a.0, b.0))),
                "arguments",
            ),
            (x.memory != y.memory && x.memory.chunks(4).zip(y.memory.chunks(4)).any(|(a, b)| a != b && !like(word(a), word(b))), "memory"),
            ((x.result ^ y.result) & mask != 0 && !like(x.result, y.result), "result"),
            (x.handed.iter().flatten().zip(y.handed.iter().flatten()).any(|(a, b)| a != b && *a != ANY && *b != ANY), "handed on"),
        ];
        if let Some(d) = differs.iter().find(|d| d.0) {
            let k = x
                .calls
                .iter()
                .zip(&y.calls)
                .position(|(a, b)| a.0 != b.0 || a.1.iter().zip(&b.1).any(|(a, b)| a.1 != b.1 && a.1 != ANY && b.1 != ANY && !like(a.0, b.0)))
                .unwrap_or(0);
            let call = |o: &Outcome| o.calls.get(k).map(|c| format!("{:x}{:x?}", c.0, c.1.iter().map(|v| v.0).collect::<Vec<_>>())).unwrap_or_default();
            let m = x.memory.iter().zip(&y.memory).position(|(a, b)| a != b).unwrap_or(0);
            return Verdict::Different(match d.1 {
                w @ ("calls" | "arguments") => format!("{w}: {} for {}", call(&y), call(&x)),
                "handed on" => {
                    let k = x.handed.iter().zip(&y.handed).position(|(a, b)| a != b).unwrap_or(0);
                    format!("handed on: {:x?} for {:x?}", y.handed.get(k), x.handed.get(k))
                }
                "memory" => format!("memory at {m:x}"),
                "only one gets to its end" => format!("{} for {}", y.stopped, x.stopped),
                w => w.into(),
            });
        }
        verdict = Verdict::Same;
    }
    verdict
}

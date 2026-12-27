//! Run one routine of a program on an emulated CPU, from inputs to outputs, without running the
//! program: its memory is mapped as the loader would map it, a stack is made, the routine is
//! called with the arguments in the CPU's calling convention, and it runs until it returns (or a
//! limit). Calls into imported libraries stop it, or return what the caller says they return. For
//! high accuracy mode's routine cases: the original's own output for each input.

use std::collections::BTreeMap;
use std::time::Duration;
use unicorn_engine::{Arch, HookType, MemType, Mode, Prot, RegisterARM, RegisterARM64, RegisterRISCV, RegisterX86, Unicorn};

/// Which CPU and calling convention.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cpu {
    /// 32-bit x86, arguments on the stack (cdecl and stdcall alike: the stack is ours).
    X86,
    /// 64-bit x86, Windows: rcx, rdx, r8, r9, then the stack after 32 bytes of shadow space.
    X64Windows,
    /// 64-bit x86, System V: rdi, rsi, rdx, rcx, r8, r9, then the stack.
    X64SysV,
    /// 32-bit ARM: r0-r3, then the stack; returns to lr.
    Arm,
    /// 64-bit RISC-V: a0-a7, then the stack; returns to ra.
    Riscv64,
    /// 64-bit ARM: x0-x7, then the stack; returns to x30.
    Arm64,
}

/// Part of the program's memory: `bytes` at `addr`, then zeros up to `size`.
#[derive(Debug, Clone)]
pub struct Region {
    pub addr: u64,
    pub size: u64,
    pub bytes: Vec<u8>,
}

/// What an import returns when the routine calls it, and how many bytes of arguments it takes off
/// the stack (stdcall).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Answer {
    pub ret: u64,
    pub pops: u32,
}

/// One call.
#[derive(Debug, Clone)]
pub struct Call {
    pub cpu: Cpu,
    pub regions: Vec<Region>,
    pub entry: u64,
    pub args: Vec<u64>,
    /// Registers set before the call, by name (`eax`, `ecx`, `x9`…).
    pub registers: Vec<(String, u64)>,
    /// Memory set before the call (a global the routine reads).
    pub memory: Vec<(u64, Vec<u8>)>,
    /// The program's import slots (pointers the loader fills) and the names they import.
    pub imports: Vec<(u64, String)>,
    /// What an import returns, by name; one not listed stops the run where it's called.
    pub answers: BTreeMap<String, Answer>,
    pub max_steps: usize,
    pub timeout: Duration,
    /// Memory read back after the run.
    pub watch: Vec<(u64, usize)>,
}

/// How a run ended and what it left.
#[derive(Debug, Clone, PartialEq)]
pub struct Outcome {
    /// It returned to its caller.
    pub returned: bool,
    /// Why it stopped, in words, when it didn't return.
    pub stop: Option<String>,
    /// The return register (eax, rax, r0, x0).
    pub return_value: u64,
    /// x86's x87 top of stack, where a routine returns a float.
    pub st0: Option<f64>,
    /// Writes to memory outside the stack, in order: (address, bytes); at most [`MAX_WRITES`].
    pub writes: Vec<(u64, Vec<u8>)>,
    /// The `watch` memory after the run.
    pub watched: Vec<(u64, Vec<u8>)>,
    /// Imports it called that were answered, in order.
    pub imports_called: Vec<String>,
    /// Pages no section, `memory` or `watch` covered that the routine touched (device registers,
    /// a buffer past the image): mapped as zeros when first touched; at most [`MAX_DEMAND_PAGES`].
    pub demand_pages: Vec<u64>,
}

/// A function of the program that isn't run when it's called: it answers as an import does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stub {
    pub addr: u64,
    pub name: String,
    pub answer: Answer,
    /// It takes its first argument in ecx (a C++ member function's `this`).
    pub this: bool,
}

/// What [`run_traced`] does and notes beside the run itself.
#[derive(Debug, Clone, Default)]
pub struct Trace {
    /// Functions that answer instead of running (32-bit x86).
    pub stubs: Vec<Stub>,
    /// Code whose blocks that ran are noted: `[from, to)`.
    pub cover: Option<(u64, u64)>,
}

/// What [`run_traced`] noted.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Traced {
    /// The imports and stubs called, in order, each with ecx when it takes one and the arguments
    /// it took off the stack.
    pub calls: Vec<(String, Vec<u32>)>,
    /// Every aligned word outside the stack the run left changed: what it was and what it is.
    pub words: BTreeMap<u64, (u32, u32)>,
    /// The blocks that ran in `cover`: where each starts and its bytes.
    pub ran: BTreeMap<u64, u32>,
}

/// The most words [`Traced::words`] follows.
const MAX_WORDS: usize = 1 << 20;
/// Where [`Trace::stubs`] lead, one place each.
const FUNCTION_STUBS: u64 = 0x7fd0_0000;
const FUNCTION_STUBS_SIZE: u64 = 0x10_0000;

/// The most writes kept.
pub const MAX_WRITES: usize = 512;
/// The most pages mapped on demand; past this an unmapped access stops the run.
pub const MAX_DEMAND_PAGES: usize = 64;
/// The most bytes `memory` and `watch` may map beyond the program.
const MAX_EXTRA_MAP: u64 = 64 << 20;
const PAGE: u64 = 0x1000;
/// Where the stack goes, and the page the routine returns to and imports lead to.
const STACK_TOP: u64 = 0x7ff0_0000;
const STACK_SIZE: u64 = 0x10_0000;
const STUBS: u64 = 0x7ffe_0000;
const STUBS_SIZE: u64 = 0x1_0000;
/// The return address the call is made with: reaching it is returning.
const RETURNED: u64 = STUBS;

/// What the hooks keep while it runs.
#[derive(Default)]
struct Run {
    returned: bool,
    stop: Option<String>,
    writes: Vec<(u64, Vec<u8>)>,
    imports_called: Vec<String>,
    demand_pages: Vec<u64>,
    traced: Traced,
}

fn arch_mode(cpu: Cpu) -> (Arch, Mode) {
    match cpu {
        Cpu::X86 => (Arch::X86, Mode::MODE_32),
        Cpu::X64Windows | Cpu::X64SysV => (Arch::X86, Mode::MODE_64),
        Cpu::Arm => (Arch::ARM, Mode::ARM),
        Cpu::Arm64 => (Arch::ARM64, Mode::LITTLE_ENDIAN),
        Cpu::Riscv64 => (Arch::RISCV, Mode::RISCV64),
    }
}

fn err(what: &str, e: unicorn_engine::uc_error) -> String {
    format!("{what}: {e:?}")
}

/// The pages covering `[addr, addr + size)`.
fn pages(addr: u64, size: u64) -> (u64, u64) {
    let start = addr & !(PAGE - 1);
    let end = addr.saturating_add(size.max(1)).saturating_add(PAGE - 1) & !(PAGE - 1);
    (start, end)
}

/// Map every region (merging the pages they share), the stack and the stub page.
fn map(uc: &mut Unicorn<'_, Run>, regions: &[Region]) -> Result<(), String> {
    let mut spans: Vec<(u64, u64)> = regions.iter().map(|r| pages(r.addr, r.size.max(r.bytes.len() as u64))).collect();
    spans.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (s, e) in spans {
        match merged.last_mut() {
            Some(last) if s <= last.1 => last.1 = last.1.max(e),
            _ => merged.push((s, e)),
        }
    }
    for (s, e) in &merged {
        if *s < STUBS + STUBS_SIZE && *e > STACK_TOP - STACK_SIZE {
            return Err("the program overlaps the emulator's stack".into());
        }
        uc.mem_map(*s, e - s, Prot::ALL).map_err(|e| err("mapping the program", e))?;
    }
    for r in regions {
        uc.mem_write(r.addr, &r.bytes).map_err(|e| err("loading the program", e))?;
    }
    uc.mem_map(STACK_TOP - STACK_SIZE, STACK_SIZE, Prot::ALL).map_err(|e| err("mapping the stack", e))?;
    uc.mem_map(STUBS, STUBS_SIZE, Prot::ALL).map_err(|e| err("mapping the stubs", e))?;
    uc.mem_write(POP_RET, &[0xdd, 0xd8, 0xc3]).map_err(|e| err("writing the stubs", e))
}

/// Whether the page at `page` is already mapped.
fn is_mapped(uc: &Unicorn<'_, Run>, page: u64) -> bool {
    uc.mem_regions().is_ok_and(|rs| rs.iter().any(|r| r.begin <= page && page <= r.end))
}

/// Map zero pages for the `memory` and `watch` ranges no section covers, so a test buffer or a
/// device register block the caller names is there to write and read.
fn map_named(uc: &mut Unicorn<'_, Run>, ranges: impl Iterator<Item = (u64, u64)>) -> Result<(), String> {
    let mut extra = 0u64;
    for (addr, len) in ranges {
        let (start, end) = pages(addr, len);
        let mut page = start;
        while page < end {
            if !is_mapped(uc, page) {
                if page < STUBS + STUBS_SIZE && page + PAGE > STACK_TOP - STACK_SIZE {
                    return Err(format!("{addr:#x} is inside the emulator's stack"));
                }
                extra = extra.saturating_add(PAGE);
                if extra > MAX_EXTRA_MAP {
                    return Err(format!("memory and watch ask for more than {} MiB outside the program", MAX_EXTRA_MAP >> 20));
                }
                uc.mem_map(page, PAGE, Prot::ALL).map_err(|e| err(&format!("mapping memory at {page:#x}"), e))?;
            }
            page = page.saturating_add(PAGE);
        }
    }
    Ok(())
}

fn x86_reg(name: &str) -> Option<RegisterX86> {
    use RegisterX86::*;
    Some(match name {
        "eax" => EAX,
        "ebx" => EBX,
        "ecx" => ECX,
        "edx" => EDX,
        "esi" => ESI,
        "edi" => EDI,
        "ebp" => EBP,
        "rax" => RAX,
        "rbx" => RBX,
        "rcx" => RCX,
        "rdx" => RDX,
        "rsi" => RSI,
        "rdi" => RDI,
        "rbp" => RBP,
        "r8" => R8,
        "r9" => R9,
        "r10" => R10,
        "r11" => R11,
        "r12" => R12,
        "r13" => R13,
        "r14" => R14,
        "r15" => R15,
        _ => return None,
    })
}

fn arm_reg(name: &str) -> Option<RegisterARM> {
    use RegisterARM::*;
    Some(match name {
        "r0" => R0,
        "r1" => R1,
        "r2" => R2,
        "r3" => R3,
        "r4" => R4,
        "r5" => R5,
        "r6" => R6,
        "r7" => R7,
        "r8" => R8,
        "r9" => R9,
        "r10" => R10,
        "r11" => R11,
        "r12" => R12,
        _ => return None,
    })
}

const ARM64_X: [RegisterARM64; 31] = {
    use RegisterARM64::*;
    [X0, X1, X2, X3, X4, X5, X6, X7, X8, X9, X10, X11, X12, X13, X14, X15, X16, X17, X18, X19, X20, X21, X22, X23, X24, X25, X26, X27, X28, X29, X30]
};

fn arm64_reg(name: &str) -> Option<RegisterARM64> {
    let n: usize = name.strip_prefix('x')?.parse().ok()?;
    ARM64_X.get(n).copied()
}

const RISCV_X: [RegisterRISCV; 32] = {
    use RegisterRISCV::*;
    [X0, X1, X2, X3, X4, X5, X6, X7, X8, X9, X10, X11, X12, X13, X14, X15, X16, X17, X18, X19, X20, X21, X22, X23, X24, X25, X26, X27, X28, X29, X30, X31]
};

/// A RISC-V register by number (`x10`) or ABI name (`a0`, `sp`, `ra`, `s0`/`fp`, `t3`).
fn riscv_reg(name: &str) -> Option<RegisterRISCV> {
    let n: usize = match name {
        "zero" => 0,
        "ra" => 1,
        "sp" => 2,
        "gp" => 3,
        "tp" => 4,
        "fp" => 8,
        _ => {
            let (kind, i) = name.split_at(1);
            let i: usize = i.parse().ok()?;
            match (kind, i) {
                ("x", 0..=31) => i,
                ("a", 0..=7) => 10 + i,
                ("t", 0..=2) => 5 + i,
                ("t", 3..=6) => 25 + i,
                ("s", 0..=1) => 8 + i,
                ("s", 2..=11) => 16 + i,
                _ => return None,
            }
        }
    };
    RISCV_X.get(n).copied()
}

fn set_reg(uc: &mut Unicorn<'_, Run>, cpu: Cpu, name: &str, value: u64) -> Result<(), String> {
    let n = name.trim().to_ascii_lowercase();
    let r = match cpu {
        Cpu::X86 | Cpu::X64Windows | Cpu::X64SysV => x86_reg(&n).map(|r| uc.reg_write(r, value)),
        Cpu::Arm => arm_reg(&n).map(|r| uc.reg_write(r, value)),
        Cpu::Arm64 => arm64_reg(&n).map(|r| uc.reg_write(r, value)),
        Cpu::Riscv64 => riscv_reg(&n).map(|r| uc.reg_write(r, value)),
    };
    match r {
        Some(Ok(())) => Ok(()),
        Some(Err(e)) => Err(err(&format!("setting {n}"), e)),
        None => Err(format!("{n} isn't a register this emulator sets for this CPU")),
    }
}

/// Make the call: arguments in registers and on the stack, the return address, the stack pointer.
fn set_up_call(uc: &mut Unicorn<'_, Run>, call: &Call) -> Result<(), String> {
    let wide = !matches!(call.cpu, Cpu::X86 | Cpu::Arm);
    let word = if wide { 8u64 } else { 4 };
    let put = |uc: &mut Unicorn<'_, Run>, at: u64, v: u64| -> Result<(), String> {
        let bytes = if wide { v.to_le_bytes().to_vec() } else { (v as u32).to_le_bytes().to_vec() };
        uc.mem_write(at, &bytes).map_err(|e| err("writing the stack", e))
    };
    let in_regs: &[&str] = match call.cpu {
        Cpu::X86 => &[],
        Cpu::X64Windows => &["rcx", "rdx", "r8", "r9"],
        Cpu::X64SysV => &["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
        Cpu::Arm => &["r0", "r1", "r2", "r3"],
        Cpu::Arm64 => &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
        Cpu::Riscv64 => &["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"],
    };
    for (name, v) in in_regs.iter().zip(call.args.iter()) {
        set_reg(uc, call.cpu, name, *v)?;
    }
    let on_stack: Vec<u64> = call.args.iter().skip(in_regs.len()).copied().collect();
    let mut sp = STACK_TOP - 0x1000;
    // Stack arguments from the last; Windows x64 keeps 32 bytes of shadow space below them.
    let shadow = if call.cpu == Cpu::X64Windows { 32 } else { 0 };
    sp -= (on_stack.len() as u64) * word;
    sp &= !0xf;
    for (i, v) in on_stack.iter().enumerate() {
        put(uc, sp + shadow + (i as u64) * word, *v)?;
    }
    match call.cpu {
        Cpu::X86 | Cpu::X64Windows | Cpu::X64SysV => {
            sp -= word;
            put(uc, sp, RETURNED)?;
            let r = if wide { RegisterX86::RSP } else { RegisterX86::ESP };
            uc.reg_write(r, sp).map_err(|e| err("setting the stack pointer", e))?;
        }
        Cpu::Arm => {
            uc.reg_write(RegisterARM::SP, sp).map_err(|e| err("setting sp", e))?;
            uc.reg_write(RegisterARM::LR, RETURNED).map_err(|e| err("setting lr", e))?;
        }
        Cpu::Arm64 => {
            uc.reg_write(RegisterARM64::SP, sp).map_err(|e| err("setting sp", e))?;
            uc.reg_write(RegisterARM64::X30, RETURNED).map_err(|e| err("setting x30", e))?;
        }
        Cpu::Riscv64 => {
            uc.reg_write(RegisterRISCV::X2, sp).map_err(|e| err("setting sp", e))?;
            uc.reg_write(RegisterRISCV::X1, RETURNED).map_err(|e| err("setting ra", e))?;
        }
    }
    Ok(())
}

/// Return to the caller from an answered import: the return register, then the return address.
fn return_from_import(uc: &mut Unicorn<'_, Run>, cpu: Cpu, answer: Answer) -> Result<(), unicorn_engine::uc_error> {
    match cpu {
        Cpu::X86 | Cpu::X64Windows | Cpu::X64SysV => {
            let wide = cpu != Cpu::X86;
            let (spr, ret, word) = if wide { (RegisterX86::RSP, RegisterX86::RAX, 8u64) } else { (RegisterX86::ESP, RegisterX86::EAX, 4) };
            let sp = uc.reg_read(spr)?;
            let mut back = [0u8; 8];
            uc.mem_read(sp, back.get_mut(..word as usize).unwrap_or(&mut []))?;
            let to = if wide { u64::from_le_bytes(back) } else { u64::from(u32::from_le_bytes([back[0], back[1], back[2], back[3]])) };
            uc.reg_write(ret, answer.ret)?;
            uc.reg_write(spr, sp + word + u64::from(answer.pops))?;
            uc.set_pc(to)
        }
        Cpu::Arm => {
            uc.reg_write(RegisterARM::R0, answer.ret)?;
            let lr = uc.reg_read(RegisterARM::LR)?;
            uc.set_pc(lr)
        }
        Cpu::Arm64 => {
            uc.reg_write(RegisterARM64::X0, answer.ret)?;
            let lr = uc.reg_read(RegisterARM64::X30)?;
            uc.set_pc(lr)
        }
        Cpu::Riscv64 => {
            uc.reg_write(RegisterRISCV::X10, answer.ret)?;
            let ra = uc.reg_read(RegisterRISCV::X1)?;
            uc.set_pc(ra)
        }
    }
}

/// Where an answered x87 maths import with two operands returns through: `fstp st(0); ret`, which
/// drops its second operand as the C runtime does.
const POP_RET: u64 = STUBS + STUBS_SIZE - 16;

/// One of [`x87_math`]'s operations: (st1, st0) or (st0, unused) to the result.
type MathFn = fn(f64, f64) -> f64;

/// x87 maths the C runtime does on the FPU stack (msvcrt's `_CIsin`, `_CIpow`…): computed here,
/// as the run can't call the DLL. Operands: 1 (st0) or 2 (st1, st0), the result in st0.
fn x87_math(name: &str) -> Option<(u8, MathFn)> {
    Some(match name.strip_prefix("_CI")? {
        "sin" => (1, |x, _| x.sin()),
        "cos" => (1, |x, _| x.cos()),
        "tan" => (1, |x, _| x.tan()),
        "asin" => (1, |x, _| x.asin()),
        "acos" => (1, |x, _| x.acos()),
        "atan" => (1, |x, _| x.atan()),
        "sqrt" => (1, |x, _| x.sqrt()),
        "exp" => (1, |x, _| x.exp()),
        "log" => (1, |x, _| x.ln()),
        "log10" => (1, |x, _| x.log10()),
        "sinh" => (1, |x, _| x.sinh()),
        "cosh" => (1, |x, _| x.cosh()),
        "tanh" => (1, |x, _| x.tanh()),
        "atan2" => (2, |y, x| y.atan2(x)),
        "pow" => (2, |x, y| x.powf(y)),
        "fmod" => (2, |x, y| x % y),
        _ => return None,
    })
}

/// Do an x87 maths import (see [`x87_math`]) and return from it.
fn do_x87_math(uc: &mut Unicorn<'_, Run>, operands: u8, f: MathFn) -> Result<(), unicorn_engine::uc_error> {
    let st0 = extended_to_f64(&uc.reg_read_long(RegisterX86::ST0)?).unwrap_or(f64::NAN);
    if operands == 1 {
        uc.reg_write_long(RegisterX86::ST0, &f64_to_extended(f(st0, 0.0)))?;
        let eax = uc.reg_read(RegisterX86::EAX)?;
        return return_from_import(uc, Cpu::X86, Answer { ret: eax, pops: 0 });
    }
    let st1 = extended_to_f64(&uc.reg_read_long(RegisterX86::ST1)?).unwrap_or(f64::NAN);
    uc.reg_write_long(RegisterX86::ST1, &f64_to_extended(f(st1, st0)))?;
    uc.set_pc(POP_RET)
}

/// An f64 as x87's 80-bit extended float.
pub fn f64_to_extended(v: f64) -> [u8; 10] {
    let bits = v.to_bits();
    let sign = if v.is_sign_negative() { 0x8000u16 } else { 0 };
    let exp = ((bits >> 52) & 0x7ff) as i32;
    let frac = bits & ((1u64 << 52) - 1);
    let (e, m): (i32, u64) = if exp == 0 && frac == 0 {
        (0, 0)
    } else if exp == 0x7ff {
        (0x7fff, (1u64 << 63) | (frac << 11))
    } else if exp == 0 {
        // A subnormal f64 is a normal extended float.
        let lz = frac.leading_zeros();
        (63 - 1074 - lz as i32 + 16383, frac << lz)
    } else {
        (exp - 1023 + 16383, (1u64 << 63) | (frac << 11))
    };
    let mut out = [0u8; 10];
    let (lo, hi) = out.split_at_mut(8);
    lo.copy_from_slice(&m.to_le_bytes());
    hi.copy_from_slice(&(sign | (e as u16 & 0x7fff)).to_le_bytes());
    out
}

/// x87's 80-bit extended float as an f64.
pub fn extended_to_f64(b: &[u8]) -> Option<f64> {
    let m = u64::from_le_bytes(b.get(..8)?.try_into().ok()?);
    let se = u16::from_le_bytes(b.get(8..10)?.try_into().ok()?);
    let sign = if se & 0x8000 != 0 { -1.0 } else { 1.0 };
    let e = i32::from(se & 0x7fff);
    if e == 0 && m == 0 {
        return Some(0.0 * sign);
    }
    if e == 0x7fff {
        return Some(if m << 1 == 0 { sign * f64::INFINITY } else { f64::NAN });
    }
    Some(sign * (m as f64 / 9_223_372_036_854_775_808.0) * 2f64.powi(e - 16383))
}

/// Run `call`. `Err` when it can't be set up; a run that stops early is an [`Outcome`] saying why.
pub fn run(call: &Call) -> Result<Outcome, String> {
    run_traced(call, &Trace::default()).map(|r| r.0)
}

/// The words at the stack's top a 32-bit callee takes: ecx first when it has one.
fn taken(uc: &Unicorn<'_, Run>, this: bool, pops: u32) -> Vec<u32> {
    let mut out = Vec::new();
    if this {
        out.push(uc.reg_read(RegisterX86::ECX).unwrap_or(0) as u32);
    }
    let sp = uc.reg_read(RegisterX86::ESP).unwrap_or(0);
    out.extend((0..u64::from(pops / 4)).map(|i| word_at(uc, sp + 4 + 4 * i)));
    out
}

fn word_at(uc: &Unicorn<'_, Run>, at: u64) -> u32 {
    let mut b = [0u8; 4];
    let _ = uc.mem_read(at, &mut b);
    u32::from_le_bytes(b)
}

/// [`run`], with some of the program's functions answering instead of running, and what it called,
/// changed and ran noted.
pub fn run_traced(call: &Call, trace: &Trace) -> Result<(Outcome, Traced), String> {
    if !trace.stubs.is_empty() && call.cpu != Cpu::X86 {
        return Err("functions only answer instead of running in 32-bit x86 code".into());
    }
    let (arch, mode) = arch_mode(call.cpu);
    let mut uc = Unicorn::new_with_data(arch, mode, Run::default()).map_err(|e| err("starting the emulator", e))?;
    map(&mut uc, &call.regions)?;
    // Each import slot points at a stub of its own; reaching one is calling that import.
    let wide = !matches!(call.cpu, Cpu::X86 | Cpu::Arm);
    let mut stub_names: BTreeMap<u64, String> = BTreeMap::new();
    for (i, (slot, name)) in call.imports.iter().enumerate().take(((STUBS_SIZE / 16) - 2) as usize) {
        let stub = STUBS + 16 * (i as u64 + 1);
        let bytes = if wide { stub.to_le_bytes().to_vec() } else { (stub as u32).to_le_bytes().to_vec() };
        if uc.mem_write(*slot, &bytes).is_ok() {
            stub_names.insert(stub, name.clone());
        }
    }
    map_named(&mut uc, call.memory.iter().map(|(a, b)| (*a, b.len() as u64)).chain(call.watch.iter().map(|(a, n)| (*a, (*n).min(4096) as u64))))?;
    for (at, bytes) in &call.memory {
        uc.mem_write(*at, bytes).map_err(|e| err(&format!("setting memory at {at:#x}"), e))?;
    }
    if !trace.stubs.is_empty() {
        uc.mem_map(FUNCTION_STUBS, FUNCTION_STUBS_SIZE, Prot::ALL).map_err(|e| err("mapping the stubs", e))?;
        for (i, s) in trace.stubs.iter().enumerate().take((FUNCTION_STUBS_SIZE / 16) as usize) {
            // jmp to its place among the stubs
            let to = (FUNCTION_STUBS + 16 * i as u64).wrapping_sub(s.addr + 5) as u32;
            let mut jump = vec![0xe9];
            jump.extend(to.to_le_bytes());
            uc.mem_write(s.addr, &jump).map_err(|e| err(&format!("replacing {}", s.name), e))?;
        }
        let stubs = trace.stubs.clone();
        uc.add_code_hook(FUNCTION_STUBS, FUNCTION_STUBS + FUNCTION_STUBS_SIZE - 1, move |uc, pc, _| {
            let Some(s) = stubs.get(((pc - FUNCTION_STUBS) / 16) as usize) else { return };
            let args = taken(uc, s.this, s.answer.pops);
            uc.get_data_mut().traced.calls.push((s.name.clone(), args));
            if return_from_import(uc, Cpu::X86, s.answer).is_err() {
                uc.get_data_mut().stop = Some(format!("{} couldn't answer", s.name));
                let _ = uc.emu_stop();
            }
        })
        .map_err(|e| err("hooking the functions that answer", e))?;
    }
    if let Some((from, to)) = trace.cover {
        uc.add_block_hook(from, to, |uc, at, size| {
            uc.get_data_mut().traced.ran.insert(at, size);
        })
        .map_err(|e| err("noting the blocks that ran", e))?;
    }
    for (name, v) in &call.registers {
        set_reg(&mut uc, call.cpu, name, *v)?;
    }
    set_up_call(&mut uc, call)?;
    let cpu = call.cpu;
    let answers = call.answers.clone();
    uc.add_code_hook(STUBS, STUBS + STUBS_SIZE - 1, move |uc, pc, _| {
        if pc == RETURNED {
            uc.get_data_mut().returned = true;
            let _ = uc.emu_stop();
            return;
        }
        if (POP_RET..POP_RET + 16).contains(&pc) {
            return;
        }
        let name = stub_names.get(&pc).cloned().unwrap_or_else(|| format!("{pc:#x}"));
        let math = if cpu == Cpu::X86 && !answers.contains_key(&name) { x87_math(&name) } else { None };
        match answers.get(&name) {
            Some(a) => {
                let args = if cpu == Cpu::X86 { taken(uc, false, a.pops) } else { Vec::new() };
                if return_from_import(uc, cpu, *a).is_ok() {
                    let run = uc.get_data_mut();
                    run.traced.calls.push((name.clone(), args));
                    run.imports_called.push(name);
                } else {
                    uc.get_data_mut().stop = Some(format!("{name} couldn't answer"));
                    let _ = uc.emu_stop();
                }
            }
            None if math.is_some_and(|(n, f)| do_x87_math(uc, n, f).is_ok()) => uc.get_data_mut().imports_called.push(name),
            _ => {
                uc.get_data_mut().stop = Some(format!("it called {name}, an import with no answer given (give one in imports)"));
                let _ = uc.emu_stop();
            }
        }
    })
    .map_err(|e| err("hooking the stubs", e))?;
    let stack = (STACK_TOP - STACK_SIZE, STACK_TOP);
    uc.add_mem_hook(HookType::MEM_WRITE, 0, u64::MAX, move |uc, kind, addr, size, value| {
        let outside = kind == MemType::WRITE && !(stack.0..stack.1).contains(&addr);
        if outside {
            for at in ((addr & !3)..addr + size as u64).step_by(4) {
                if uc.get_data().traced.words.len() < MAX_WORDS && !uc.get_data().traced.words.contains_key(&at) {
                    let was = word_at(uc, at);
                    uc.get_data_mut().traced.words.insert(at, (was, was));
                }
            }
        }
        if outside && uc.get_data().writes.len() < MAX_WRITES {
            let bytes = value.to_le_bytes().get(..size.min(8)).map(<[u8]>::to_vec).unwrap_or_default();
            uc.get_data_mut().writes.push((addr, bytes));
        }
        true
    })
    .map_err(|e| err("hooking writes", e))?;
    // An address nothing covers (a device register, a buffer past the image) gets a zero page the
    // first time it's touched, up to a limit; the null page stays unmapped, as a real fault.
    uc.add_mem_hook(HookType::MEM_UNMAPPED, 0, u64::MAX, |uc, _kind, addr, _size, _value| {
        let page = addr & !(PAGE - 1);
        if page < 0x1_0000 || uc.get_data().demand_pages.len() >= MAX_DEMAND_PAGES {
            return false;
        }
        if uc.mem_map(page, PAGE, Prot::ALL).is_err() {
            return false;
        }
        uc.get_data_mut().demand_pages.push(page);
        true
    })
    .map_err(|e| err("hooking unmapped memory", e))?;
    let started = uc.emu_start(call.entry, 0, u64::try_from(call.timeout.as_micros()).unwrap_or(u64::MAX), call.max_steps);
    let pc = uc.pc_read().unwrap_or(0);
    // On RISC-V the stub page's hook doesn't stop the CPU before it runs the zero bytes at the
    // return address (an illegal instruction there), so it stops one instruction on: reaching the
    // return address is returning.
    let returned = uc.get_data().returned || (call.cpu == Cpu::Riscv64 && (RETURNED..RETURNED + 8).contains(&pc));
    let stop = match (&started, returned) {
        (_, true) => None,
        (Err(e), false) => Some(uc.get_data().stop.clone().unwrap_or_else(|| format!("the CPU stopped at {pc:#x}: {e:?}"))),
        (Ok(()), false) => Some(
            uc.get_data()
                .stop
                .clone()
                .unwrap_or_else(|| format!("it hadn't returned after {} instructions or {} ms (at {pc:#x})", call.max_steps, call.timeout.as_millis())),
        ),
    };
    let return_value = match call.cpu {
        Cpu::X86 => uc.reg_read(RegisterX86::EAX),
        Cpu::X64Windows | Cpu::X64SysV => uc.reg_read(RegisterX86::RAX),
        Cpu::Arm => uc.reg_read(RegisterARM::R0),
        Cpu::Arm64 => uc.reg_read(RegisterARM64::X0),
        Cpu::Riscv64 => uc.reg_read(RegisterRISCV::X10),
    }
    .unwrap_or(0);
    let st0 = match call.cpu {
        Cpu::X86 | Cpu::X64Windows | Cpu::X64SysV => uc.reg_read_long(RegisterX86::ST0).ok().and_then(|b| extended_to_f64(&b)),
        _ => None,
    };
    let watched = call.watch.iter().map(|(a, n)| (*a, uc.mem_read_as_vec(*a, (*n).min(4096)).unwrap_or_default())).collect();
    let mut traced = std::mem::take(&mut uc.get_data_mut().traced);
    for (at, (_, now)) in &mut traced.words {
        *now = word_at(&uc, *at);
    }
    traced.words.retain(|_, (was, now)| was != now);
    let data = uc.get_data();
    let outcome = Outcome {
        returned,
        stop,
        return_value,
        st0,
        writes: data.writes.clone(),
        watched,
        imports_called: data.imports_called.clone(),
        demand_pages: data.demand_pages.clone(),
    };
    Ok((outcome, traced))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(cpu: Cpu, code: Vec<u8>, args: Vec<u64>) -> Call {
        Call {
            cpu,
            regions: vec![Region { addr: 0x40_1000, size: 0x2000, bytes: code }],
            entry: 0x40_1000,
            args,
            registers: Vec::new(),
            memory: Vec::new(),
            imports: Vec::new(),
            answers: BTreeMap::new(),
            max_steps: 10_000,
            timeout: Duration::from_secs(5),
            watch: Vec::new(),
        }
    }

    #[test]
    fn a_function_answers_instead_of_running_and_what_changed_is_noted() {
        // push 7; mov ecx, 0x402010; call 0x401020; mov [0x402000], eax; mov [0x402004], 0; ret
        let mut code = vec![0x6a, 0x07, 0xb9, 0x10, 0x20, 0x40, 0x00, 0xe8, 0x14, 0x00, 0x00, 0x00, 0xa3, 0x00, 0x20, 0x40, 0x00];
        code.extend([0xc7, 0x05, 0x04, 0x20, 0x40, 0x00, 0, 0, 0, 0, 0xc3]);
        code.resize(0x20, 0xcc);
        code.extend([0xcc; 8]);
        let stub = Stub { addr: 0x40_1020, name: "Get".into(), answer: Answer { ret: 9, pops: 4 }, this: true };
        let trace = Trace { stubs: vec![stub], cover: Some((0x40_1000, 0x40_101c)) };
        let (out, traced) = run_traced(&call(Cpu::X86, code, vec![]), &trace).unwrap();
        assert!(out.returned, "{out:?}");
        assert_eq!(traced.calls, [("Get".to_string(), vec![0x40_2010, 7])]);
        assert_eq!(traced.words, [(0x40_2000, (0, 9))].into(), "a word written as it was isn't changed");
        assert_eq!(traced.ran.values().sum::<u32>(), 0x1c, "every byte of it ran");
    }

    #[test]
    fn a_routine_runs_from_its_arguments_to_its_return_value() {
        // mov eax, [esp+4]; add eax, [esp+8]; mov [0x402000], eax; ret
        let code = vec![0x8b, 0x44, 0x24, 0x04, 0x03, 0x44, 0x24, 0x08, 0xa3, 0x00, 0x20, 0x40, 0x00, 0xc3];
        let out = run(&Call { watch: vec![(0x40_2000, 4)], ..call(Cpu::X86, code, vec![40, 2]) }).unwrap();
        assert!(out.returned, "{out:?}");
        assert_eq!(out.return_value, 42);
        assert_eq!(out.writes, vec![(0x40_2000, vec![42, 0, 0, 0])]);
        assert_eq!(out.watched, vec![(0x40_2000, vec![42, 0, 0, 0])]);
        // 64-bit Windows: lea rax, [rcx+rdx]; ret
        let out = run(&call(Cpu::X64Windows, vec![0x48, 0x8d, 0x04, 0x11, 0xc3], vec![40, 2])).unwrap();
        assert_eq!((out.returned, out.return_value), (true, 42));
    }

    #[test]
    fn a_float_comes_back_in_st0_and_an_endless_loop_stops_at_its_limit() {
        // fld dword [esp+4]; fadd st0, st0; ret
        let code = vec![0xd9, 0x44, 0x24, 0x04, 0xd8, 0xc0, 0xc3];
        let out = run(&call(Cpu::X86, code, vec![u64::from(1.25f32.to_bits())])).unwrap();
        assert_eq!(out.st0, Some(2.5));
        // jmp $
        let out = run(&Call { max_steps: 1000, ..call(Cpu::X86, vec![0xeb, 0xfe], vec![]) }).unwrap();
        assert!(!out.returned && out.stop.unwrap().contains("hadn't returned"));
    }

    #[test]
    fn an_import_is_answered_or_stops_the_run_by_name() {
        // call [0x402000]; add eax, 1; ret     (0x402000 is the import slot)
        let code = vec![0xff, 0x15, 0x00, 0x20, 0x40, 0x00, 0x83, 0xc0, 0x01, 0xc3];
        let base = Call { imports: vec![(0x40_2000, "__vbaFpI2".into())], ..call(Cpu::X86, code, vec![]) };
        let stopped = run(&base).unwrap();
        assert!(!stopped.returned && stopped.stop.unwrap().contains("__vbaFpI2"));
        let mut answered = base.clone();
        answered.answers.insert("__vbaFpI2".into(), Answer { ret: 9, pops: 0 });
        let out = run(&answered).unwrap();
        assert_eq!((out.returned, out.return_value, out.imports_called), (true, 10, vec!["__vbaFpI2".to_string()]));
    }

    /// msvcrt's x87 maths imports are done by the emulator: one operand, and two with a pop.
    #[test]
    fn the_c_runtimes_x87_maths_is_done_without_an_answer() {
        // fld dword [esp+4]; call [0x402000]; ret
        let code = vec![0xd9, 0x44, 0x24, 0x04, 0xff, 0x15, 0x00, 0x20, 0x40, 0x00, 0xc3];
        let c = Call { imports: vec![(0x40_2000, "_CIatan".into())], ..call(Cpu::X86, code, vec![u64::from(1.0f32.to_bits())]) };
        let out = run(&c).unwrap();
        assert!(out.returned, "{out:?}");
        assert!((out.st0.unwrap() - std::f64::consts::FRAC_PI_4).abs() < 1e-12);
        // fld dword [esp+4]; fld dword [esp+8]; call [0x402000]; fadd st0, st0; ret   (2^3, doubled)
        let code = vec![0xd9, 0x44, 0x24, 0x04, 0xd9, 0x44, 0x24, 0x08, 0xff, 0x15, 0x00, 0x20, 0x40, 0x00, 0xd8, 0xc0, 0xc3];
        let c = Call { imports: vec![(0x40_2000, "_CIpow".into())], ..call(Cpu::X86, code, vec![u64::from(2.0f32.to_bits()), u64::from(3.0f32.to_bits())]) };
        let out = run(&c).unwrap();
        assert_eq!((out.returned, out.st0), (true, Some(16.0)), "{out:?}");
        for v in [1.0, -2.5, 1e-310, f64::INFINITY, 0.0, 123456.789] {
            assert_eq!(extended_to_f64(&f64_to_extended(v)), Some(v));
        }
    }

    /// RISC-V: arguments in a0.., the result in a0, returning to ra (an OS kernel's routines).
    #[test]
    fn a_riscv_routine_runs_and_returns() {
        // add a0, a0, a1; ret
        let code = [0x00b5_0533u32, 0x0000_8067].iter().flat_map(|w| w.to_le_bytes()).collect();
        let out = run(&call(Cpu::Riscv64, code, vec![40, 2])).unwrap();
        assert_eq!((out.returned, out.return_value), (true, 42), "{out:?}");
        assert!(out.stop.is_none());
        assert_eq!(riscv_reg("a0"), Some(RegisterRISCV::X10));
        assert_eq!(riscv_reg("sp"), Some(RegisterRISCV::X2));
        assert_eq!(riscv_reg("s2"), Some(RegisterRISCV::X18));
        assert_eq!(riscv_reg("t6"), Some(RegisterRISCV::X31));
        assert_eq!((riscv_reg("x32"), riscv_reg("a8")), (None, None));
    }

    #[test]
    fn memory_outside_the_program_is_mapped_when_named_or_touched() {
        // lbu a2, 0(a0); sb a2, 0(a1); mv a0, a2; ret: copy a byte from a buffer past the image
        // to a device register nothing maps.
        let code = [0x0005_4603u32, 0x00c5_8023, 0x0006_0513, 0x0000_8067].iter().flat_map(|w| w.to_le_bytes()).collect();
        let mut c = call(Cpu::Riscv64, code, vec![0x8020_0000, 0x1000_0000]);
        c.memory.push((0x8020_0000, vec![0x5a]));
        c.watch.push((0x1000_0000, 1));
        let out = run(&c).unwrap();
        assert_eq!((out.returned, out.return_value), (true, 0x5a), "{out:?}");
        assert_eq!(out.watched, vec![(0x1000_0000, vec![0x5a])]);
        assert!(out.demand_pages.is_empty(), "named memory and watch are mapped up front: {out:?}");
        // Unnamed, the device page is mapped when it's touched, and said so.
        c.watch.clear();
        let out = run(&c).unwrap();
        assert!(out.returned, "{out:?}");
        assert_eq!(out.demand_pages, vec![0x1000_0000]);
        // The null page is still a fault.
        let mut c = call(Cpu::Riscv64, [0x0005_4603u32, 0x0000_8067].iter().flat_map(|w| w.to_le_bytes()).collect(), vec![0x10]);
        c.max_steps = 10;
        let out = run(&c).unwrap();
        assert!(!out.returned && out.demand_pages.is_empty(), "{out:?}");
        // Memory inside the emulator's stack is refused.
        let mut c = call(Cpu::X86, vec![0xc3], vec![]);
        c.memory.push((STACK_TOP + 0x100, vec![1]));
        assert!(run(&c).unwrap_err().contains("stack"));
    }

    #[test]
    fn an_unknown_register_is_refused_and_extended_floats_convert() {
        let mut c = call(Cpu::X86, vec![0xc3], vec![]);
        c.registers.push(("xmm9".into(), 1));
        assert!(run(&c).unwrap_err().contains("xmm9"));
        // 1.0 as x87 extended: mantissa 0x8000…, exponent 16383.
        let mut one = 0x8000_0000_0000_0000u64.to_le_bytes().to_vec();
        one.extend_from_slice(&16383u16.to_le_bytes());
        assert_eq!(extended_to_f64(&one), Some(1.0));
        assert_eq!(extended_to_f64(&[0; 10]), Some(0.0));
        assert_eq!(extended_to_f64(&[1, 2]), None);
    }
}

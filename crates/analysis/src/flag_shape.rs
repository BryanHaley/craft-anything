//! The shape of a program's code that its compile flags leave: frame pointers, arguments stored
//! to the stack on entry and values stored and read straight back (unoptimised code), tail calls,
//! unrolled loops, how function starts are aligned and what fills the gaps, which functions pop
//! their own arguments, check a stack cookie or start with `endbr`, and instructions that need a
//! later instruction-set level. `craft_anything_formats::toolchain::flags` judges it.

use craft_anything_disasm::{Flow, Image, Insn, Kind, Mode, Op, Program, canonical_reg};
use craft_anything_formats::Format;
use craft_anything_formats::toolchain::{self, flags::CodeShape};
use std::collections::BTreeSet;

/// Most functions looked at.
pub const MAX_FUNCTIONS: usize = 4_000;
/// Most instructions of one function looked at.
const MAX_INSNS: usize = 20_000;
/// How far into a function its set-up is looked for.
const ENTRY_WINDOW: usize = 12;
/// The longest gap between functions classified.
const MAX_GAP: u64 = 64;

struct Regs {
    sp: &'static [&'static str],
    fp: &'static [&'static str],
    args: &'static [&'static str],
}

fn regs(mode: Mode, pe: bool) -> Regs {
    match mode {
        Mode::X16 | Mode::X32 => Regs { sp: &["rsp"], fp: &["rbp"], args: &[] },
        Mode::X64 if pe => Regs { sp: &["rsp"], fp: &["rbp"], args: &["rcx", "rdx", "r8", "r9"] },
        Mode::X64 => Regs { sp: &["rsp"], fp: &["rbp"], args: &["rdi", "rsi", "rdx", "rcx", "r8", "r9"] },
        Mode::A64 => Regs { sp: &["sp"], fp: &["x29"], args: &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"] },
        Mode::A32 | Mode::T32 => Regs { sp: &["sp", "r13"], fp: &["r7", "r11", "fp"], args: &["r0", "r1", "r2", "r3"] },
        Mode::Mips32 | Mode::Mips32El | Mode::Mips64 | Mode::Mips64El => Regs { sp: &["sp"], fp: &["fp", "s8"], args: &["a0", "a1", "a2", "a3"] },
        Mode::Ppc32 | Mode::Ppc64 | Mode::Ppc64El => Regs { sp: &["r1"], fp: &["r31"], args: &["r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10"] },
        Mode::Rv32 | Mode::Rv64 => Regs { sp: &["sp"], fp: &["s0", "fp"], args: &["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"] },
        Mode::M68k => Regs { sp: &["sp", "a7"], fp: &["a6"], args: &[] },
    }
}

fn is(set: &[&str], r: &str) -> bool {
    let c = canonical_reg(r);
    set.iter().any(|x| *x == c || *x == r)
}

/// The stack slot (base, displacement) an instruction's memory operand names, when its base is
/// the stack or frame pointer.
fn slot(i: &Insn, r: &Regs) -> Option<(String, i64)> {
    i.ops.iter().find_map(|o| match o {
        Op::Mem(m) => m.base.as_deref().filter(|b| m.index.is_none() && (is(r.sp, b) || is(r.fp, b))).map(|b| (canonical_reg(b), m.disp)),
        _ => None,
    })
}

/// A store's slot and the registers it stores.
fn store(i: &Insn, r: &Regs, x86: bool) -> Option<((String, i64), Vec<String>)> {
    let s = slot(i, r)?;
    let stores = match i.kind {
        Kind::Store | Kind::StorePair => true,
        Kind::Mov if x86 => matches!(i.ops.first(), Some(Op::Mem(_))),
        _ => false,
    };
    stores.then(|| (s, i.ops.iter().filter_map(|o| if let Op::Reg(x) = o { Some(x.clone()) } else { None }).collect()))
}

fn load(i: &Insn, r: &Regs, x86: bool) -> Option<(String, i64)> {
    let loads = match i.kind {
        Kind::Load | Kind::LoadPair => true,
        Kind::Mov | Kind::MovSx | Kind::MovZx if x86 => matches!(i.ops.get(1), Some(Op::Mem(_))),
        _ => false,
    };
    if loads { slot(i, r) } else { None }
}

/// Whether a loop body's steps repeat: the mnemonics (without the closing compare and branch)
/// are three or more copies of one step (four of a one-instruction step).
fn repeats(body: &[&str]) -> bool {
    let n = body.len();
    (1..=n / 3).any(|p| {
        let copies = n / p;
        (copies >= 3 && p >= 2 || copies >= 4) && n.is_multiple_of(p) && (p..n).all(|i| body[i] == body[i - p])
    })
}

/// Measure `prog`'s code. `cookie` is the /GS security cookie's address, when the program has one;
/// functions at `left_out` (a runtime library's, when debug information says which) aren't measured.
pub fn measure(img: &Image, prog: &Program, cookie: Option<u64>, left_out: &BTreeSet<u64>) -> CodeShape {
    let mode = prog.mode;
    let x86 = matches!(mode, Mode::X16 | Mode::X32 | Mode::X64);
    let r = regs(mode, img.bin.format == Format::Pe);
    let mut s = CodeShape { processor: mode.name().into(), register_arguments: !r.args.is_empty(), ..CodeShape::default() };
    if !prog.decoded {
        return s;
    }
    let isa: BTreeSet<&str> = if mode.is_mips() {
        toolchain::catalogue()
            .map(|c| c.isa_insn.iter().filter(|i| i.arch == "mips").flat_map(|i| i.mnemonics.iter().map(String::as_str)).collect())
            .unwrap_or_default()
    } else {
        BTreeSet::new()
    };
    let funcs: Vec<_> = prog
        .functions
        .values()
        .filter(|f| f.thunk_of.is_none() && f.name_source != "import_thunk" && f.insn_count >= 3)
        .filter(|f| {
            let out = left_out.contains(&(f.entry & !1));
            s.library_functions += usize::from(out);
            !out
        })
        .take(MAX_FUNCTIONS)
        .collect();

    // Starts and the gaps between functions.
    let mut entries: Vec<(u64, u64)> = funcs.iter().map(|f| (f.entry & !1, f.end)).collect();
    entries.sort_unstable();
    for (k, &(entry, end)) in entries.iter().enumerate() {
        s.starts += 1;
        if entry % 16 == 0 {
            s.aligned_16 += 1;
        }
        let Some(&(next, _)) = entries.get(k + 1) else { continue };
        if end <= entry || next <= end || next - end > MAX_GAP {
            continue;
        }
        let Some(bytes) = img.read(end, (next - end) as usize) else { continue };
        let kind = if bytes.iter().all(|&b| b == 0xcc) {
            "int3 (0xcc)"
        } else if bytes.iter().all(|&b| b == 0x90) {
            "nop (0x90)"
        } else if bytes.iter().all(|&b| b == 0) {
            "zero bytes"
        } else if nops(img, end, next) {
            "multi-byte nops"
        } else {
            "other bytes"
        };
        *s.padding.entry(kind.into()).or_default() += 1;
    }

    for f in funcs {
        let mut insns = prog.instructions(img, f, !isa.is_empty() || x86);
        insns.truncate(MAX_INSNS);
        insns.sort_by_key(|i| i.addr);
        if insns.is_empty() {
            continue;
        }
        s.functions += 1;
        s.instructions += insns.len();
        let entry = f.entry & !1;
        let head: Vec<&Insn> = insns.iter().filter(|i| i.addr >= entry).take(ENTRY_WINDOW).collect();
        if head
            .iter()
            .any(|i| i.writes.iter().any(|w| is(r.fp, w)) && i.reads.iter().any(|x| is(r.sp, x)) && !matches!(i.kind, Kind::Load | Kind::Push | Kind::Pop))
        {
            s.frame_pointer += 1;
        }
        let spilled = head.iter().any(|i| store(i, &r, x86).is_some_and(|(_, regs)| regs.iter().any(|x| is(r.args, x))));
        if spilled {
            s.argument_spills += 1;
        }
        if head.first().is_some_and(|i| i.addr == entry && i.mnemonic.starts_with("endbr")) {
            s.endbr += 1;
        }
        let mut stack = 0usize;
        let mut reloads = 0usize;
        for (k, i) in insns.iter().enumerate() {
            if slot(i, &r).is_some() {
                stack += 1;
            }
            if let (Some((at, _)), Some(next)) = (store(i, &r, x86), insns.get(k + 1))
                && load(next, &r, x86).as_ref() == Some(&at)
            {
                reloads += 1;
            }
            if !isa.is_empty() && isa.contains(i.mnemonic.as_str()) {
                *s.isa_instructions.entry(i.mnemonic.clone()).or_default() += 1;
            }
            // A loop: a branch back into the function.
            if let Flow::Cond { target } | Flow::Jump { target } = i.flow
                && target < i.addr
                && f.contains(target)
            {
                s.loops += 1;
                let body: Vec<&str> = insns.iter().filter(|x| x.addr >= target && x.addr <= i.addr).map(|x| x.mnemonic.as_str()).collect();
                let steps = body.len().saturating_sub(if mode.delay_slots() { 3 } else { 2 });
                if steps >= 4 && repeats(&body[..steps]) {
                    s.unrolled_loops += 1;
                }
            }
        }
        s.stack_accesses += stack;
        s.store_reloads += reloads;
        if spilled || reloads >= 1 {
            s.unoptimised_looking += 1;
        }
        if !f.tail_calls.is_empty() {
            s.tail_calls += 1;
        }
        if f.returns {
            s.returning += 1;
            if insns.iter().any(|i| i.flow == Flow::Return && i.ops.iter().any(|o| matches!(o, Op::Imm(n) if *n > 0))) {
                s.callee_pops += 1;
            }
        }
        if cookie.is_some_and(|c| insns.iter().any(|i| i.refs.contains(&c))) {
            s.cookie_checks += 1;
        }
        if prog.callees(f).iter().any(|c| c.name.as_deref().is_some_and(|n| n.trim_start_matches('_') == "stack_chk_fail" || n.starts_with("__stack_chk_fail")))
        {
            s.stack_checks += 1;
        }
    }
    s
}

/// Whether `start..end` decodes as no-operation instructions only.
fn nops(img: &Image, start: u64, end: u64) -> bool {
    let mut a = start;
    while a < end {
        match img.decode(a, false) {
            Some(i) if i.kind == Kind::Nop && i.len > 0 => a = i.end(),
            _ => return false,
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use craft_anything_disasm::Limits;
    use object::write::{Object, StandardSection, Symbol, SymbolSection};
    use object::{Architecture, BinaryFormat, Endianness, SymbolFlags, SymbolKind, SymbolScope};
    use std::sync::Arc;

    /// An x86-64 object holding `count` copies of `code`, each a function, 16 bytes apart when
    /// `align`, padded with int3.
    fn program(code: &[u8], count: usize, align: bool) -> (Image, Program) {
        program_for(Architecture::X86_64, code, count, align)
    }

    fn program_for(arch: Architecture, code: &[u8], count: usize, align: bool) -> (Image, Program) {
        let mut o = Object::new(BinaryFormat::Elf, arch, Endianness::Little);
        let text = o.section_id(StandardSection::Text);
        for k in 0..count {
            let mut body = code.to_vec();
            if align {
                body.resize(code.len().div_ceil(16) * 16, 0xcc);
            } else {
                body.push(0xcc);
            }
            let at = o.append_section_data(text, &body, 1);
            o.add_symbol(Symbol {
                name: format!("f{k}").into_bytes(),
                value: at,
                size: code.len() as u64,
                kind: SymbolKind::Text,
                scope: SymbolScope::Linkage,
                weak: false,
                section: SymbolSection::Section(text),
                flags: SymbolFlags::None,
            });
        }
        let img = Image::parse(Arc::from(o.write().unwrap())).unwrap();
        let prog = Program::analyze(&img, &Limits::default(), &craft_anything_disasm::NoControl).unwrap();
        (img, prog)
    }

    /// What GCC -O0 writes for `int f(int a) { int b = a + 1; return b; }`: a frame pointer, the
    /// argument stored to its slot, the sum stored and read straight back.
    const O0: &[u8] = &[
        0x55, // push rbp
        0x48, 0x89, 0xe5, // mov rbp, rsp
        0x89, 0x7d, 0xec, // mov [rbp-0x14], edi
        0x8b, 0x45, 0xec, // mov eax, [rbp-0x14]
        0x83, 0xc0, 0x01, // add eax, 1
        0x89, 0x45, 0xfc, // mov [rbp-4], eax
        0x8b, 0x45, 0xfc, // mov eax, [rbp-4]
        0x5d, // pop rbp
        0xc3, // ret
    ];
    /// The same at -O2: `lea eax, [rdi+1]; ret`, and a loop summing an array unrolled four times.
    const O2: &[u8] = &[
        0x8d, 0x47, 0x01, // lea eax, [rdi+1]
        0x31, 0xc0, // xor eax, eax
        0x03, 0x07, // add eax, [rdi]
        0x03, 0x47, 0x04, // add eax, [rdi+4]
        0x03, 0x47, 0x08, // add eax, [rdi+8]
        0x03, 0x47, 0x0c, // add eax, [rdi+12]
        0x48, 0x83, 0xc7, 0x10, // add rdi, 16
        0x48, 0x39, 0xf7, // cmp rdi, rsi
        0x75, 0xec, // jne back to the first add
        0xc3, // ret
    ];

    #[test]
    fn unoptimised_code_shows_its_spills_and_frame_and_optimised_code_doesnt() {
        let (img, prog) = program(O0, 12, false);
        let s = measure(&img, &prog, None, &BTreeSet::new());
        assert!(s.functions >= 10, "{s:?}");
        assert!(s.unoptimised_looking * 10 >= s.functions * 9 && s.frame_pointer * 10 >= s.functions * 9, "{s:?}");
        assert!(s.store_reloads >= s.functions);
        let (img, prog) = program(O2, 12, true);
        let o = measure(&img, &prog, None, &BTreeSet::new());
        let all: BTreeSet<u64> = prog.functions.keys().copied().collect();
        let none = measure(&img, &prog, None, &all);
        assert_eq!((none.functions, none.library_functions), (0, o.functions), "functions left out aren't measured, and are counted");
        assert_eq!((o.unoptimised_looking, o.frame_pointer), (0, 0), "{o:?}");
        assert!(o.unrolled_loops >= 1 && o.loops >= o.unrolled_loops, "{o:?}");
        assert!(o.aligned_16 == o.starts && s.aligned_16 < s.starts, "aligned {o:?} unaligned {s:?}");
        assert!(o.padding.contains_key("int3 (0xcc)"));
    }

    /// MSVC /Od on 32-bit x86, `int f(int a) { int b = a + 1; return b; }`: the argument comes on
    /// the stack, so nothing is spilled, and under a third of the instructions touch the stack;
    /// the sum stored and read straight back still says no optimiser ran.
    #[test]
    fn unoptimised_32_bit_x86_code_is_seen_by_its_store_and_reload() {
        const OD: &[u8] = &[
            0x55, // push ebp
            0x8b, 0xec, // mov ebp, esp
            0x51, // push ecx
            0x8b, 0x45, 0x08, // mov eax, [ebp+8]
            0x83, 0xc0, 0x01, // add eax, 1
            0x89, 0x45, 0xfc, // mov [ebp-4], eax
            0x8b, 0x45, 0xfc, // mov eax, [ebp-4]
            0x8b, 0xe5, // mov esp, ebp
            0x5d, // pop ebp
            0xc3, // ret
        ];
        let (img, prog) = program_for(Architecture::I386, OD, 12, false);
        let s = measure(&img, &prog, None, &BTreeSet::new());
        assert!(s.functions >= 10 && s.stack_accesses * 100 < s.instructions * 35, "{s:?}");
        assert_eq!((s.unoptimised_looking, s.argument_spills), (s.functions, 0), "{s:?}");
    }

    #[test]
    fn a_step_repeated_is_a_repeat_and_a_mixed_body_is_not() {
        assert!(repeats(&["add", "add", "add", "add"]));
        assert!(repeats(&["mov", "add", "mov", "add", "mov", "add"]));
        assert!(!repeats(&["mov", "add", "mov", "sub", "mov", "add"]));
        assert!(!repeats(&["add", "add", "add"]));
        assert!(!repeats(&[]));
    }
}

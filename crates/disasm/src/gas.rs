//! One instruction as GNU assembler source (AT&T syntax for x86), so a program can be taken apart
//! into assembly files and put back together (instruction matching's partial re-assembly).
//!
//! The text is meant to assemble back to the very bytes it came from: where one instruction has
//! several encodings, the line says which (`{disp32}`, `{disp8}`, `mov.s`). Whether it really does
//! is for the caller to check by assembling it; a line that doesn't is written as its bytes
//! ([`bytes_line`]). An address the caller names (a branch target, a memory address, an immediate
//! that is an address) is written as that name, so the code can move.

use crate::decode::{Flow, Mode};
use iced_x86::{Decoder, DecoderOptions, Formatter, GasFormatter, Instruction, OpKind, Register, SymbolResolver, SymbolResult};

/// Where an instruction uses an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Use {
    /// A branch or call target.
    Branch,
    /// A memory operand's address (absolute or PC-relative).
    Memory,
    /// An immediate operand that is an address.
    Immediate,
}

/// One instruction's assembly text and how many bytes it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub text: String,
    pub len: usize,
}

/// What goes at the top of every file for `mode`: the instruction set and the assembler settings
/// that keep it from changing what is written (MIPS reordering, macro expansion). `None` when this
/// module can't write `mode`'s instructions.
pub fn prelude(mode: Mode) -> Option<&'static str> {
    Some(match mode {
        Mode::X32 => "\t.code32\n",
        Mode::X64 => "\t.code64\n",
        Mode::T32 => "\t.syntax unified\n\t.thumb\n",
        Mode::A32 => "\t.syntax unified\n\t.arm\n",
        m if m.is_mips() => "\t.set noreorder\n\t.set noat\n",
        // Gekko's paired singles need the assembler's -mgekko; registers are written as numbers.
        Mode::Ppc32 => "\t.machine gekko\n",
        Mode::M68k => "\t.arch 68000\n",
        _ => return None,
    })
}

/// Whether [`line`] can write `mode`'s instructions.
pub fn supports(mode: Mode) -> bool {
    prelude(mode).is_some()
}

/// Bytes written as they are: for data, and for an instruction no text reproduces.
pub fn bytes_line(bytes: &[u8]) -> String {
    let mut s = String::from("\t.byte ");
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            s.push_str(", ");
        }
        s.push_str(&format!("{b:#04x}"));
    }
    s
}

/// The instruction at `addr` (its bytes start `bytes`) as assembly text. `name` gives the name to
/// write for an address in place of the number; with none, numbers are written as they are, which
/// assembles to the same bytes only where the instruction stays at `addr`. `None` when it can't be
/// written (an invalid instruction, or a processor this module doesn't write).
pub fn line(mode: Mode, bytes: &[u8], addr: u64, name: &dyn Fn(u64, Use) -> Option<String>) -> Option<Line> {
    match mode {
        Mode::X32 => x86(32, bytes, addr, name),
        Mode::X64 => x86(64, bytes, addr, name),
        m if supports(m) => decoded(m, bytes, addr, name),
        _ => None,
    }
}

/// Another processor: the decoder's own text, which is written in the assembler's syntax, with a
/// branch target's number replaced by its name.
fn decoded(mode: Mode, bytes: &[u8], addr: u64, name: &dyn Fn(u64, Use) -> Option<String>) -> Option<Line> {
    let insn = crate::decode::decode(mode, bytes, addr, true)?;
    let mut operands = insn.operands.clone();
    if let Flow::Jump { target } | Flow::Cond { target } | Flow::Call { target } = insn.flow
        && let Some(n) = name(target, Use::Branch)
    {
        operands = replace_number(&operands, target, &n);
    }
    // LLVM's assembler crashes on a Thumb `[pc]` with no offset; `[pc, #0]` is the same encoding.
    if matches!(mode, Mode::T32 | Mode::A32) {
        operands = operands.replace("[pc]", "[pc, #0]");
    }
    // A Thumb `bl` is one instruction of two halves before Thumb-2; `bl.w` doesn't assemble there.
    let mnemonic = if mode == Mode::T32 && insn.mnemonic == "bl.w" { "bl" } else { insn.mnemonic.as_str() };
    let text = if operands.is_empty() { format!("\t{mnemonic}") } else { format!("\t{mnemonic} {operands}") };
    Some(Line { text, len: usize::from(insn.len) })
}

/// `operands` with the number `value` (written `0x…`, as the decoders write addresses) replaced by
/// `with`; unchanged when it isn't there.
fn replace_number(operands: &str, value: u64, with: &str) -> String {
    let hex = format!("{value:#x}");
    let mut out = String::with_capacity(operands.len() + with.len());
    let mut rest = operands;
    while let Some(i) = rest.find(&hex) {
        let after = &rest[i + hex.len()..];
        let ends = !after.starts_with(|c: char| c.is_ascii_hexdigit());
        let starts = rest[..i].chars().next_back().is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_');
        out.push_str(&rest[..i]);
        if ends && starts {
            out.push_str(with);
        } else {
            out.push_str(&hex);
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

/// The names one x86 instruction's operands are written with.
struct Names {
    /// (instruction operand, address, name).
    named: Vec<(u32, u64, String)>,
}

impl SymbolResolver for Names {
    fn symbol(&mut self, _ins: &Instruction, _operand: u32, instruction_operand: Option<u32>, address: u64, _size: u32) -> Option<SymbolResult<'_>> {
        let op = instruction_operand?;
        self.named.iter().find(|(o, a, _)| *o == op && *a == address).map(|(_, a, n)| SymbolResult::with_string(*a, n.clone()))
    }
}

/// The opcode byte after an x86 instruction's prefixes (and REX), with the byte after it.
fn opcode_and_modrm(bytes: &[u8], bits: u32) -> Option<(u8, u8)> {
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        let prefix = matches!(b, 0x66 | 0x67 | 0xF2 | 0xF3 | 0x2E | 0x36 | 0x3E | 0x26 | 0x64 | 0x65 | 0xF0) || (bits == 64 && (0x40..=0x4F).contains(&b));
        if !prefix {
            return Some((b, *bytes.get(i + 1)?));
        }
        i += 1;
    }
    None
}

fn x86(bits: u32, bytes: &[u8], addr: u64, name: &dyn Fn(u64, Use) -> Option<String>) -> Option<Line> {
    let mut dec = Decoder::with_ip(bits, bytes, addr, DecoderOptions::NONE);
    if !dec.can_decode() {
        return None;
    }
    let ins = dec.decode();
    if ins.is_invalid() {
        return None;
    }
    let mut named = Vec::new();
    for op in 0..ins.op_count() {
        let wanted = match ins.op_kind(op) {
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => Some((ins.near_branch_target(), Use::Branch)),
            OpKind::Memory if ins.is_ip_rel_memory_operand() => Some((ins.ip_rel_memory_address(), Use::Memory)),
            OpKind::Memory if ins.memory_base() == Register::None => Some((ins.memory_displacement64(), Use::Memory)),
            OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate64 => Some((ins.immediate(op), Use::Immediate)),
            _ => None,
        };
        if let Some((a, u)) = wanted
            && let Some(n) = name(a, u)
        {
            named.push((op, a, n));
        }
    }
    let memory_named = named.iter().any(|(op, _, _)| ins.op_kind(*op) == OpKind::Memory);
    let mut f = GasFormatter::with_options(Some(Box::new(Names { named })), None);
    let o = f.options_mut();
    o.set_hex_prefix("0x");
    o.set_uppercase_hex(false);
    o.set_branch_leading_zeros(false);
    o.set_displacement_leading_zeros(false);
    o.set_leading_zeros(false);
    o.set_rip_relative_addresses(true);
    o.set_show_branch_size(false);
    let mut body = String::new();
    f.format(&ins, &mut body);
    // The encodings an assembler wouldn't pick by itself.
    let mut hints = String::new();
    if ins.is_jmp_near() || ins.is_jcc_near() {
        hints.push_str("{disp32} ");
    }
    if (0..ins.op_count()).any(|op| ins.op_kind(op) == OpKind::Memory) && !memory_named {
        // In 32-bit code the displacement is a 32-bit value, which may be negative.
        let disp = if bits == 64 { ins.memory_displacement64() as i64 } else { i64::from(ins.memory_displacement32() as i32) };
        let has_base = ins.memory_base() != Register::None && !ins.is_ip_rel_memory_operand();
        match ins.memory_displ_size() {
            1 if disp == 0 => hints.push_str("{disp8} "),
            // iced says 8 for a 32-bit displacement in 64-bit code.
            4 | 8 if has_base && i8::try_from(disp).is_ok() => hints.push_str("{disp32} "),
            _ => {}
        }
    }
    // A move between registers in its load form (8A/8B with a register operand).
    if let Some((op, modrm)) = opcode_and_modrm(&bytes[..ins.len().min(bytes.len())], bits)
        && matches!(op, 0x8A | 0x8B)
        && modrm >> 6 == 3
        && let Some(space) = body.find(' ')
    {
        body.insert_str(space, ".s");
    }
    Some(Line { text: format!("\t{hints}{body}"), len: ins.len() })
}

/// What an x86 instruction's constant field holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldKind {
    /// A branch's distance to `target`, measured from the instruction's end.
    Branch { target: u64 },
    /// A RIP-relative operand's distance to `target`, measured from the instruction's end.
    IpRel { target: u64 },
    /// A displacement or immediate holding `value` as it is (an address only where something
    /// proves it, such as a base relocation at the field).
    Value { value: u64 },
}

/// A constant field of an x86 instruction: where it is (bytes from the instruction's start), its
/// size, and what it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddrField {
    pub offset: u8,
    pub size: u8,
    pub kind: FieldKind,
}

/// The constant fields of the x86 instruction at `addr` (its bytes start `bytes`): branch
/// distances, displacements and immediates. Empty for other processors and invalid bytes.
pub fn x86_fields(mode: Mode, bytes: &[u8], addr: u64) -> Vec<AddrField> {
    let bits = match mode {
        Mode::X32 => 32,
        Mode::X64 => 64,
        _ => return Vec::new(),
    };
    let mut dec = Decoder::with_ip(bits, bytes, addr, DecoderOptions::NONE);
    if !dec.can_decode() {
        return Vec::new();
    }
    let ins = dec.decode();
    if ins.is_invalid() {
        return Vec::new();
    }
    let co = dec.get_constant_offsets(&ins);
    let branch = (0..ins.op_count()).any(|op| matches!(ins.op_kind(op), OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64));
    let value_at = |off: usize, size: usize| -> u64 {
        let mut b = [0u8; 8];
        if let Some(s) = bytes.get(off..off + size.min(8)) {
            b[..s.len()].copy_from_slice(s);
        }
        u64::from_le_bytes(b)
    };
    let mut v = Vec::new();
    if co.has_displacement() {
        let kind = if branch {
            FieldKind::Branch { target: ins.near_branch_target() }
        } else if ins.is_ip_rel_memory_operand() {
            FieldKind::IpRel { target: ins.ip_rel_memory_address() }
        } else {
            FieldKind::Value { value: value_at(co.displacement_offset(), co.displacement_size()) }
        };
        v.push(AddrField { offset: co.displacement_offset() as u8, size: co.displacement_size() as u8, kind });
    }
    if co.has_immediate() {
        let kind = if branch && !co.has_displacement() {
            FieldKind::Branch { target: ins.near_branch_target() }
        } else {
            FieldKind::Value { value: value_at(co.immediate_offset(), co.immediate_size()) }
        };
        v.push(AddrField { offset: co.immediate_offset() as u8, size: co.immediate_size() as u8, kind });
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn none(_: u64, _: Use) -> Option<String> {
        None
    }

    #[test]
    fn x86_lines_say_which_encoding() {
        // jmp near with a short distance, mov ecx,[eax+0] with a byte displacement, mov eax,ebx in
        // its load form: each needs the line to say so, or an assembler picks another encoding.
        let near = line(Mode::X32, &[0xE9, 0x02, 0, 0, 0], 0x1000, &none).map(|l| l.text);
        assert!(near.as_deref().is_some_and(|t| t.contains("{disp32}") && t.contains("jmp")), "{near:?}");
        let zero = line(Mode::X32, &[0x8B, 0x48, 0x00], 0x1000, &none).map(|l| l.text);
        assert!(zero.as_deref().is_some_and(|t| t.contains("{disp8}")), "{zero:?}");
        let load = line(Mode::X32, &[0x8B, 0xC3], 0x1000, &none).map(|l| l.text);
        assert!(load.as_deref().is_some_and(|t| t.contains("mov") && t.contains(".s ")), "{load:?}");
        let store = line(Mode::X32, &[0x89, 0xD8], 0x1000, &none).map(|l| l.text);
        assert!(store.as_deref().is_some_and(|t| !t.contains(".s ")), "{store:?}");
    }

    #[test]
    fn a_long_displacement_that_would_fit_a_byte_keeps_its_length() {
        // nopl 0x0(%rax,%rax,1) with a 32-bit zero (64-bit padding): iced calls its size 8.
        let pad = line(Mode::X64, &[0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00], 0x1000, &none).map(|l| l.text);
        assert!(pad.as_deref().is_some_and(|t| t.contains("{disp32}")), "{pad:?}");
        // mov ecx,[eax-4] with a 32-bit displacement in 32-bit code: negative, still fits a byte.
        let neg = line(Mode::X32, &[0x8B, 0x88, 0xFC, 0xFF, 0xFF, 0xFF], 0x1000, &none).map(|l| l.text);
        assert!(neg.as_deref().is_some_and(|t| t.contains("{disp32}")), "{neg:?}");
        // The same with a byte displacement needs nothing.
        let short = line(Mode::X32, &[0x8B, 0x48, 0xFC], 0x1000, &none).map(|l| l.text);
        assert!(short.as_deref().is_some_and(|t| !t.contains('{')), "{short:?}");
    }

    #[test]
    fn named_addresses_replace_numbers() {
        let names = |a: u64, u: Use| match (a, u) {
            (0x2000, Use::Branch) => Some("callee".to_string()),
            (0x403000, Use::Memory) => Some("table".to_string()),
            _ => None,
        };
        // call 0x2000; mov eax,[0x403000]
        let call = line(Mode::X32, &[0xE8, 0xFB, 0x0F, 0, 0], 0x1000, &names).map(|l| l.text);
        assert!(call.as_deref().is_some_and(|t| t.contains("callee") && !t.contains("0x2000")), "{call:?}");
        let load = line(Mode::X32, &[0xA1, 0x00, 0x30, 0x40, 0x00], 0x1000, &names).map(|l| l.text);
        assert!(load.as_deref().is_some_and(|t| t.contains("table")), "{load:?}");
        // MIPS: jal 0x80010100 named.
        let jal = line(Mode::Mips32, &[0x0C, 0x00, 0x40, 0x40], 0x8000_0000, &|a, _| (a == 0x8001_0100).then(|| "f".to_string())).map(|l| l.text);
        assert!(jal.as_deref().is_some_and(|t| t.ends_with("jal f")), "{jal:?}");
    }

    #[test]
    fn x86_fields_say_where_addresses_are() {
        // call rel32 at 0x1000 to 0x1010: a branch field at 1, 4 bytes.
        let call = x86_fields(Mode::X32, &[0xE8, 0x0B, 0, 0, 0], 0x1000);
        assert_eq!(call, vec![AddrField { offset: 1, size: 4, kind: FieldKind::Branch { target: 0x1010 } }]);
        // mov eax, [rip+0x10] at 0x1000 (6 bytes): RIP-relative to 0x1016.
        let rip = x86_fields(Mode::X64, &[0x8B, 0x05, 0x10, 0, 0, 0], 0x1000);
        assert_eq!(rip, vec![AddrField { offset: 2, size: 4, kind: FieldKind::IpRel { target: 0x1016 } }]);
        // mov dword [0x404000], 0x401000: a displacement and an immediate, both values.
        let both = x86_fields(Mode::X32, &[0xC7, 0x05, 0x00, 0x40, 0x40, 0x00, 0x00, 0x10, 0x40, 0x00], 0x1000);
        assert_eq!(
            both,
            vec![
                AddrField { offset: 2, size: 4, kind: FieldKind::Value { value: 0x404000 } },
                AddrField { offset: 6, size: 4, kind: FieldKind::Value { value: 0x401000 } }
            ]
        );
        assert!(x86_fields(Mode::A32, &[0, 0, 0, 0], 0).is_empty());
    }

    #[test]
    fn thumb_lines_assemble_for_an_armv4t() {
        let none = |_: u64, _: Use| None;
        // bl: no `.w`, which only Thumb-2 has.
        let bl = line(Mode::T32, &[0x00, 0xF0, 0x00, 0xF8], 0x8000000, &none).map(|l| l.text);
        assert!(bl.as_deref().is_some_and(|t| t.starts_with("\tbl ") && !t.contains(".w")), "{bl:?}");
        // ldr r1, [pc]: with its zero offset written, as LLVM crashes on it without.
        let ldr = line(Mode::T32, &[0x00, 0x49], 0x8000000, &none).map(|l| l.text);
        assert!(ldr.as_deref().is_some_and(|t| t.contains("[pc, #0]")), "{ldr:?}");
    }

    #[test]
    fn a_number_is_replaced_only_where_it_stands_alone() {
        assert_eq!(replace_number("$a0, 0x10, 0x100", 0x10, "x"), "$a0, x, 0x100");
        assert_eq!(replace_number("0x1000", 0x100, "x"), "0x1000");
    }

    #[test]
    fn garbage_is_none_not_a_panic() {
        for mode in [Mode::X32, Mode::X64, Mode::T32, Mode::A32, Mode::Mips32] {
            for b in 0..=255u8 {
                let _ = line(mode, &[b, 0xFF, b, 0x0F], 0xFFFF_FFFF_FFFF_FFFC, &none);
            }
            assert!(line(mode, &[], 0, &none).is_none());
        }
        assert!(line(Mode::Rv32, &[0x67, 0x80, 0, 0], 0, &none).is_none());
        assert_eq!(bytes_line(&[1, 0xAB]), "\t.byte 0x01, 0xab");
    }
}

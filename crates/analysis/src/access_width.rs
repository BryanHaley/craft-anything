//! How many bytes an instruction loads or stores, and whether a load keeps the sign: what the type
//! of the field or variable it reads or writes decides. Each processor says it in its own way: the
//! operand's size on x86, the operation's name on most others, the register's on AArch64. A
//! processor with no entry says nothing.

use craft_anything_disasm::Mode;

/// One load or store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Access {
    pub store: bool,
    pub bytes: u8,
    /// Whether a load narrower than a register is sign-extended; `None` when the operation doesn't say.
    pub signed: Option<bool>,
}

/// A processor's loads and stores by name: (name, whether it stores, bytes, sign).
type Names = &'static [(&'static str, bool, u8, Option<bool>)];

const SIGNED: Option<bool> = Some(true);
const UNSIGNED: Option<bool> = Some(false);

const ARM: Names = &[
    ("ldrsb", false, 1, SIGNED),
    ("ldrsh", false, 2, SIGNED),
    ("ldrb", false, 1, UNSIGNED),
    ("ldrh", false, 2, UNSIGNED),
    ("ldrd", false, 8, None),
    ("ldr", false, 4, None),
    ("strb", true, 1, None),
    ("strh", true, 2, None),
    ("strd", true, 8, None),
    ("str", true, 4, None),
];
const MIPS: Names = &[
    ("lb", false, 1, SIGNED),
    ("lbu", false, 1, UNSIGNED),
    ("lh", false, 2, SIGNED),
    ("lhu", false, 2, UNSIGNED),
    ("lw", false, 4, None),
    ("lwu", false, 4, UNSIGNED),
    ("ld", false, 8, None),
    ("lwc1", false, 4, None),
    ("l.s", false, 4, None),
    ("ldc1", false, 8, None),
    ("l.d", false, 8, None),
    ("sb", true, 1, None),
    ("sh", true, 2, None),
    ("sw", true, 4, None),
    ("sd", true, 8, None),
    ("swc1", true, 4, None),
    ("s.s", true, 4, None),
    ("sdc1", true, 8, None),
    ("s.d", true, 8, None),
];
const RISCV: Names = &[
    ("lb", false, 1, SIGNED),
    ("lbu", false, 1, UNSIGNED),
    ("lh", false, 2, SIGNED),
    ("lhu", false, 2, UNSIGNED),
    ("lw", false, 4, None),
    ("lwu", false, 4, UNSIGNED),
    ("ld", false, 8, None),
    ("flw", false, 4, None),
    ("fld", false, 8, None),
    ("sb", true, 1, None),
    ("sh", true, 2, None),
    ("sw", true, 4, None),
    ("sd", true, 8, None),
    ("fsw", true, 4, None),
    ("fsd", true, 8, None),
];
const POWERPC: Names = &[
    ("lbz", false, 1, UNSIGNED),
    ("lhz", false, 2, UNSIGNED),
    ("lha", false, 2, SIGNED),
    ("lwz", false, 4, None),
    ("lwa", false, 4, SIGNED),
    ("ld", false, 8, None),
    ("lfs", false, 4, None),
    ("lfd", false, 8, None),
    ("stb", true, 1, None),
    ("sth", true, 2, None),
    ("stw", true, 4, None),
    ("std", true, 8, None),
    ("stfs", true, 4, None),
    ("stfd", true, 8, None),
];
/// AArch64's whose name says the width; a plain `ldr` or `str` is as wide as its register.
const AARCH64: Names = &[
    ("ldrsb", false, 1, SIGNED),
    ("ldrsh", false, 2, SIGNED),
    ("ldrsw", false, 4, SIGNED),
    ("ldrb", false, 1, UNSIGNED),
    ("ldrh", false, 2, UNSIGNED),
    ("strb", true, 1, None),
    ("strh", true, 2, None),
];

/// What `token` (an instruction as [`crate::insn_match`] writes it: `movzx eax,[ecx+0x4]/1`)
/// loads or stores on `mode`'s processor. `None` for an instruction that does neither, and for a
/// processor whose loads and stores aren't known here.
pub fn access(mode: Mode, token: &str) -> Option<Access> {
    let (name, operands) = token.split_once(' ')?;
    let by_name = |names: Names, trim: &dyn Fn(&str) -> bool| {
        names.iter().find(|n| name == n.0 || name.strip_prefix(n.0).is_some_and(trim)).map(|&(_, store, bytes, signed)| Access { store, bytes, signed })
    };
    match mode {
        Mode::X16 | Mode::X32 | Mode::X64 => x86(name, operands),
        // A condition or a width mark may follow: `ldrbne`, `ldr.w`.
        Mode::A32 | Mode::T32 => by_name(ARM, &|rest| rest.starts_with('.') || CONDITIONS.contains(&rest)),
        Mode::A64 => {
            let name = name.replacen("ldur", "ldr", 1).replacen("stur", "str", 1);
            if name == "ldr" || name == "str" {
                let bytes = match operands.chars().next()? {
                    'x' | 'd' => 8,
                    'w' | 's' => 4,
                    'q' => 16,
                    'h' => 2,
                    'b' => 1,
                    _ => return None,
                };
                return Some(Access { store: name == "str", bytes, signed: None });
            }
            AARCH64.iter().find(|n| n.0 == name).map(|&(_, store, bytes, signed)| Access { store, bytes, signed })
        }
        Mode::Rv32 | Mode::Rv64 => {
            let name = name.strip_prefix("c.").unwrap_or(name).trim_end_matches("sp");
            RISCV.iter().find(|n| n.0 == name).map(|&(_, store, bytes, signed)| Access { store, bytes, signed })
        }
        m if m.is_mips() => by_name(MIPS, &|_| false),
        // The update and indexed forms: `lwzu`, `lwzx`, `lwzux`.
        m if m.is_ppc() => by_name(POWERPC, &|rest| ["u", "x", "ux"].contains(&rest)),
        Mode::M68k => m68k(name, operands),
        _ => None,
    }
}

const CONDITIONS: &[&str] = &["eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "hs", "lo"];

/// x86: the memory operand's size, and `movsx` or `movzx` for the sign.
fn x86(name: &str, operands: &str) -> Option<Access> {
    if name == "lea" {
        return None;
    }
    let at = operands.find('[')?;
    let close = at + operands[at..].find("]/")? + 2;
    let bytes: u8 = operands[close..].chars().take_while(char::is_ascii_digit).collect::<String>().parse().ok()?;
    let signed = match name {
        n if n.starts_with("movsx") => SIGNED,
        n if n.starts_with("movzx") => UNSIGNED,
        _ => None,
    };
    // The first operand is written, except by those that only compare it or push it.
    let first = !operands[..at].contains(',');
    let reads =
        ["cmp", "test", "push", "call", "jmp", "fld", "fild", "fcom", "fcomp", "fadd", "fsub", "fmul", "fdiv", "fsubr", "fdivr", "mul", "imul", "div", "idiv"];
    (bytes > 0).then_some(Access { store: first && !reads.contains(&name), bytes, signed })
}

/// The 68000 family: the operation's suffix, where an operand is in memory.
fn m68k(name: &str, operands: &str) -> Option<Access> {
    let (operation, suffix) = name.rsplit_once('.')?;
    let bytes = match suffix {
        "b" => 1,
        "w" => 2,
        "l" | "s" => 4,
        "d" => 8,
        _ => return None,
    };
    let last = operands.rfind(',').map_or(operands, |c| &operands[c + 1..]);
    let memory = |s: &str| s.contains(['[', '(']);
    if !memory(operands) || operation == "lea" {
        return None;
    }
    Some(Access { store: memory(last) && !["cmp", "cmpi", "tst"].contains(&operation), bytes, signed: None })
}

/// Said of an access: `reads 1 byte, sign-extended`.
fn said(a: Access) -> String {
    let bytes = if a.bytes == 1 { "1 byte".to_string() } else { format!("{} bytes", a.bytes) };
    let sign = match a.signed {
        Some(true) => ", sign-extended",
        Some(false) => ", zero-extended",
        None => "",
    };
    format!("{} {bytes}{sign}", if a.store { "writes" } else { "reads" })
}

/// Whether `original` and `rebuild` are both loads, or both stores, of another width or sign, and
/// the two said as a person reads them.
pub fn difference(mode: Mode, original: &str, rebuild: &str) -> Option<(String, String)> {
    let (a, b) = (access(mode, original)?, access(mode, rebuild)?);
    let sign = matches!((a.signed, b.signed), (Some(x), Some(y)) if x != y);
    (a.store == b.store && (a.bytes != b.bytes || sign)).then(|| (said(a), said(b)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A field read or written at another width, or with another sign, is told apart on each
    /// processor; the same width, and a load against a store, aren't a difference.
    #[test]
    fn another_width_or_sign_is_told_apart_on_each_processor() {
        let differ: &[(Mode, &str, &str)] = &[
            (Mode::X32, "movsx eax,[ecx+0x4]/1", "mov eax,[ecx+0x4]/4"),
            (Mode::X32, "movzx eax,[ecx+0x4]/1", "movsx eax,[ecx+0x4]/1"),
            (Mode::X64, "mov [rcx+0x4]/2,ax", "mov [rcx+0x4]/4,eax"),
            (Mode::X32, "cmp [ecx+0x4]/1,0x0", "cmp [ecx+0x4]/4,0x0"),
            (Mode::T32, "ldrb r0,[r1+0x4]/0", "ldr r0,[r1+0x4]/4"),
            (Mode::A32, "ldrshne r0,[r1+0x4]/0", "ldrhne r0,[r1+0x4]/0"),
            (Mode::A64, "ldr w0,[x1+0x4]/0", "ldr x0,[x1+0x4]/0"),
            (Mode::Mips32, "lbu $v0,[$a0+0x4]/1", "lb $v0,[$a0+0x4]/1"),
            (Mode::Ppc32, "stbu r0,[r3+0x4]/1", "stwu r0,[r3+0x4]/4"),
            (Mode::Rv32, "c.lwsp a0,[sp+0x4]/4", "lh a0,[sp+0x4]/2"),
            (Mode::M68k, "move.w [a0+0x4]/2,d0", "move.l [a0+0x4]/4,d0"),
        ];
        for (mode, a, b) in differ {
            assert!(difference(*mode, a, b).is_some(), "{mode:?}: {a} / {b}");
            assert_eq!(difference(*mode, a, a), None, "{mode:?}: {a}");
        }
        assert_eq!(difference(Mode::X32, "mov eax,[ecx+0x4]/4", "mov [ecx+0x4]/1,al"), None, "a load isn't a store");
        assert_eq!(difference(Mode::X32, "lea eax,[ecx+0x4]/0", "mov eax,[ecx+0x4]/4"), None);
        assert_eq!(difference(Mode::Mips32, "addu $v0,$a0,$a1", "lb $v0,[$a0+0x4]/1"), None);
        let (a, b) = difference(Mode::X32, "movsx eax,[ecx+0x4]/1", "mov eax,[ecx+0x4]/4").unwrap();
        assert!(a.contains("1 byte, sign-extended") && b.contains("4 bytes"), "{a} / {b}");
    }
}

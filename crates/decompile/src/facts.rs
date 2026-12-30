//! What's known about compilers, processors and well-known library functions, as tables.

use crate::image::Import;
use crate::shape::{Convention, Gives, Proto};
use iced_x86::Register;
use std::collections::HashMap;
use std::path::Path;

/// Registers a 32-bit Windows or System V function has to give back as they were.
pub fn is_kept(r: Register) -> bool {
    matches!(r, Register::EBX | Register::ESI | Register::EDI | Register::EBP)
}

/// Flags of Visual C++ that change the code it makes: one of each group at most.
pub const FLAGS: &[&[&str]] = &[&["/GX"], &["/G5", "/G6", "/G7"], &["/Ob1", "/Ob2"], &["/GS"], &["/Oy-"], &["/Op"], &["/GR"], &["/arch:SSE", "/arch:SSE2"]];

/// Instructions the compiler never makes from C or C++: a program that has them was given them.
/// (Its own library has some, so this is for a program's own code.)
pub fn by_hand(m: iced_x86::Mnemonic) -> bool {
    BY_HAND.contains(&m)
}

const BY_HAND: &[iced_x86::Mnemonic] = {
    use iced_x86::Mnemonic::*;
    &[
        Pushad,
        Popad,
        Pushfd,
        Popfd,
        Rdtsc,
        Cpuid,
        Rdpmc,
        Emms,
        Femms,
        Movd,
        Movq,
        Packuswb,
        Packssdw,
        Packsswb,
        Punpcklbw,
        Punpckhbw,
        Punpcklwd,
        Punpckhwd,
        Punpckldq,
        Punpckhdq,
        Paddb,
        Paddw,
        Paddd,
        Paddusb,
        Paddusw,
        Paddsb,
        Paddsw,
        Psubb,
        Psubw,
        Psubd,
        Psubusb,
        Psubusw,
        Pmullw,
        Pmulhw,
        Pmaddwd,
        Pand,
        Pandn,
        Por,
        Pxor,
        Psllw,
        Pslld,
        Psllq,
        Psrlw,
        Psrld,
        Psrlq,
        Psraw,
        Psrad,
        Pcmpeqb,
        Pcmpeqw,
        Pcmpeqd,
        Pcmpgtb,
        Pcmpgtw,
        Pcmpgtd,
        Pfadd,
        Pfmul,
        Pfsub,
        Prefetchnta,
        Prefetcht0,
        Prefetchw,
        Movntq,
        Bsf,
        Bsr,
        Bswap,
        Xadd,
        Cmpxchg,
        Cmpxchg8b,
        Loop,
        Loope,
        Loopne,
        Jecxz,
        Rcl,
        Rcr,
        Xlatb,
        Lodsb,
        Lodsw,
        Lodsd,
        Lahf,
        Cli,
        Sti,
        In,
        Out,
        Bt,
        Bts,
        Btr,
        Btc,
        Aaa,
        Aas,
        Aam,
        Aad,
        Daa,
        Das,
        Into,
        Bound,
        Fbstp,
        Fbld,
    ]
};

/// Helpers the compiler calls by itself, with arguments in places of their own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Helper {
    /// A floating-point number to a whole one.
    FloatToInt,
    /// A C function whose numbers go on the floating-point stack: its name and how many.
    Math(&'static str, u32),
    /// 64-bit arithmetic.
    Long(&'static str),
    /// A 64-bit number moved by so many bits.
    Shift(&'static str),
    /// Room on the stack, eax bytes.
    Stack,
    /// Sets up an exception frame.
    Prolog,
}

const HELPERS: &[(&str, Helper)] = &[
    ("__ftol", Helper::FloatToInt),
    ("__ftol2", Helper::FloatToInt),
    ("__CIpow", Helper::Math("pow", 2)),
    ("__CIacos", Helper::Math("acos", 1)),
    ("__CIasin", Helper::Math("asin", 1)),
    ("__CIatan2", Helper::Math("atan2", 2)),
    ("__CIcosh", Helper::Math("cosh", 1)),
    ("__CIsinh", Helper::Math("sinh", 1)),
    ("__CItanh", Helper::Math("tanh", 1)),
    ("__CIfmod", Helper::Math("fmod", 2)),
    ("__CIexp", Helper::Math("exp", 1)),
    ("__CIlog", Helper::Math("log", 1)),
    ("__CIlog10", Helper::Math("log10", 1)),
    ("__CIsqrt", Helper::Math("sqrt", 1)),
    ("__CIsin", Helper::Math("sin", 1)),
    ("__CIcos", Helper::Math("cos", 1)),
    ("__CItan", Helper::Math("tan", 1)),
    ("__CIatan", Helper::Math("atan", 1)),
    ("__allmul", Helper::Long("*")),
    ("__alldiv", Helper::Long("/")),
    ("__allrem", Helper::Long("%")),
    ("__aulldiv", Helper::Long("u/")),
    ("__aullrem", Helper::Long("u%")),
    ("__chkstk", Helper::Stack),
    ("__alloca_probe", Helper::Stack),
    ("__EH_prolog", Helper::Prolog),
];

/// Those only looked for in object files ([`crate::program::Program::object`]).
const LATER: &[(&str, Helper)] =
    &[("__ftol2_sse", Helper::FloatToInt), ("__allshl", Helper::Shift("<<")), ("__allshr", Helper::Shift(">>")), ("__aullshr", Helper::Shift("u>>"))];

pub fn later(name: &str) -> Option<Helper> {
    LATER.iter().find(|h| h.0 == name).map(|h| h.1)
}

/// The proto of one of those.
pub fn later_proto(name: &str) -> Option<Proto> {
    let base = Proto { name: Some(name.to_string()), returns: true, gives: Gives::Long, ..Proto::default() };
    Some(match later(name)? {
        // The number in edx:eax, and how far in cl.
        Helper::Shift(_) => Proto { chosen: 1 | 2 | 4, ..base },
        _ => Proto { floats: 1, ..base },
    })
}

/// `__chkstk` finds room on the stack for as many bytes as eax has, and changes no other register:
/// how many, where the code before the call says.
pub fn room(code: &[iced_x86::Instruction]) -> Option<u32> {
    use iced_x86::{FlowControl, Mnemonic, OpKind, Register};
    let sets = code.iter().rev().take(8).take_while(|i| i.flow_control() == FlowControl::Next).find(|i| i.op0_register() == Register::EAX)?;
    (sets.mnemonic() == Mnemonic::Mov && sets.op1_kind() == OpKind::Immediate32).then(|| sets.immediate32())
}

pub fn helper(name: &str) -> Option<Helper> {
    HELPERS.iter().find(|h| h.0 == name).map(|h| h.1)
}

const VARARGS: &[&str] = &["_printf", "_fprintf", "_sprintf", "__snprintf", "_sscanf", "_fscanf", "_scanf", "_swprintf", "__open", "_wsprintfA", "_wsprintfW"];

const NEVER_RETURNS: &[&str] =
    &["__CxxThrowException@8", "_exit", "__exit", "_abort", "__amsg_exit", "?terminate@@YAXXZ", "?_Xlen@std@@YAXXZ", "?_Xran@std@@YAXXZ"];

/// What's known of a library function from its name alone, when its code doesn't say it.
pub fn library(name: &str) -> Option<Proto> {
    let base = Proto { name: Some(name.to_string()), returns: true, ..Proto::default() };
    if let Some(h) = helper(name) {
        return Some(match h {
            Helper::FloatToInt => Proto { floats: 1, gives: Gives::Long, ..base },
            Helper::Math(_, n) => Proto { floats: n, gives: Gives::Float, ..base },
            Helper::Long(_) => Proto { stack: 4, pops: 16, convention: Convention::Stdcall, gives: Gives::Long, ..base },
            Helper::Stack | Helper::Prolog | Helper::Shift(_) => base,
        });
    }
    if VARARGS.contains(&name) {
        return Some(Proto { varargs: true, gives: Gives::Int(4), ..base });
    }
    if NEVER_RETURNS.contains(&name) {
        let words = name.rsplit_once('@').and_then(|(_, n)| n.parse::<u32>().ok()).unwrap_or(0) / 4;
        let (stack, pops) = if words > 0 { (words, words * 4) } else { (u32::from(name == "_exit" || name == "__exit"), 0) };
        return Some(Proto { returns: false, stack, pops, ..base });
    }
    // Written for fractions of its own kind of register, which reading the code doesn't show.
    if matches!(name, "_floor" | "_ceil") {
        return Some(Proto { stack: 2, gives: Gives::Float, ..base });
    }
    None
}

/// An imported function, its argument bytes from the import libraries' decorated names.
pub fn import(i: &Import, sizes: &HashMap<String, u32>) -> Proto {
    let base =
        Proto { name: Some(i.name.clone()), returns: !matches!(i.name.as_str(), "ExitProcess" | "ExitThread"), gives: Gives::Int(4), ..Proto::default() };
    // `@Name@n`: the first two arguments go in registers.
    if let Some((_, n)) = i.name.strip_prefix('@').and_then(|n| n.rsplit_once('@'))
        && let Ok(n) = n.parse::<u32>()
    {
        let stack = (n / 4).saturating_sub(2);
        return Proto { convention: Convention::Fast, ecx: n >= 4, edx: n >= 8, stack, pops: stack * 4, ..base };
    }
    // `_Name@n`: the callee takes so many bytes off the stack.
    if let Some((_, n)) = i.name.strip_prefix('_').and_then(|n| n.rsplit_once('@'))
        && let Ok(n) = n.parse::<u32>()
    {
        return Proto { convention: Convention::Stdcall, stack: n / 4, pops: n, ..base };
    }
    match sizes.get(&i.name) {
        Some(n) => Proto { convention: Convention::Stdcall, stack: n / 4, pops: *n, ..base },
        None => Proto { varargs: true, ..base },
    }
}

/// The argument bytes of every `_Name@n` in a folder's import libraries.
pub fn import_sizes(folders: &[std::path::PathBuf]) -> HashMap<String, u32> {
    let mut out = HashMap::new();
    for f in folders {
        let Ok(list) = std::fs::read_dir(f) else { continue };
        for e in list.flatten() {
            if e.path().extension().is_some_and(|x| x.eq_ignore_ascii_case("lib")) && e.metadata().is_ok_and(|m| m.len() < 4 << 20) {
                read_sizes(&e.path(), &mut out);
            }
        }
    }
    out
}

/// A library function's first bytes, `None` where the linker fills something in.
pub type Code = Vec<Option<u8>>;

/// How much of a function is compared, and how much of that has to be more than what's filled in.
const ENOUGH: (usize, usize) = (64, 24);

/// The code of the compiler's own helpers in a folder's libraries: what they take isn't where any
/// function's arguments are, so a call of one that nobody named can't be read.
pub fn helper_code(folders: &[std::path::PathBuf]) -> Vec<(&'static str, Code)> {
    let mut out = Vec::new();
    for f in folders {
        let Ok(list) = std::fs::read_dir(f) else { continue };
        for e in list.flatten() {
            if e.path().extension().is_some_and(|x| x.eq_ignore_ascii_case("lib"))
                && e.metadata().is_ok_and(|m| m.len() < 4 << 20)
                && let Ok(b) = std::fs::read(e.path())
            {
                helpers_in(&b, &mut out);
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

fn helpers_in(b: &[u8], out: &mut Vec<(&'static str, Code)>) -> Option<()> {
    let big = |o: usize| b.get(o..o + 4).map(|n| u32::from_be_bytes([n[0], n[1], n[2], n[3]]) as usize);
    let n = big(68)?;
    let names = b.get(72usize.checked_add(n.checked_mul(4)?)?..)?;
    for (k, name) in names.split(|c| *c == 0).take(n).enumerate() {
        let known = HELPERS.iter().map(|h| h.0).find(|h| h.as_bytes() == name);
        if let (Some(known), Some(at)) = (known, big(72 + 4 * k)) {
            out.extend(code_of(b.get(at.checked_add(60)?..)?, known).map(|c| (known, c)));
        }
    }
    Some(())
}

/// The code of one function of an object file.
fn code_of(o: &[u8], name: &str) -> Option<Code> {
    use crate::image::{text_at, u16_at, u32_at};
    let (symbols, count) = (u32_at(o, 8)? as usize, u32_at(o, 12)? as usize);
    let strings = symbols.checked_add(count.checked_mul(18)?)?;
    let called = |s: usize| {
        if u32_at(o, s) == Some(0) { text_at(o, strings + u32_at(o, s + 4).unwrap_or(0) as usize) } else { text_at(o.get(..s + 8).unwrap_or(&[]), s) }
    };
    let mut k = 0;
    while k < count {
        let s = symbols + 18 * k;
        let section = u16_at(o, s + 12)?;
        if section > 0 && section < 0x7fff && called(s) == name {
            let (from, head) = (u32_at(o, s + 8)? as usize, 20 + usize::from(u16_at(o, 16)?) + 40 * (usize::from(section) - 1));
            let (size, raw) = (u32_at(o, head + 16)? as usize, u32_at(o, head + 20)? as usize);
            let (links, many) = (u32_at(o, head + 24)? as usize, usize::from(u16_at(o, head + 32)?));
            let mut code: Code = o.get(raw + from..(raw + from + ENOUGH.0).min(raw + size))?.iter().map(|b| Some(*b)).collect();
            for l in 0..many {
                let at = (u32_at(o, links + 10 * l)? as usize).wrapping_sub(from);
                (0..4).filter_map(|j| at.checked_add(j)).for_each(|j| {
                    if let Some(c) = code.get_mut(j) {
                        *c = None;
                    }
                });
            }
            return (code.iter().flatten().count() >= ENOUGH.1).then_some(code);
        }
        k += 1 + usize::from(*o.get(s + 17)?);
    }
    None
}

fn read_sizes(path: &Path, out: &mut HashMap<String, u32>) {
    let Ok(b) = std::fs::read(path) else { return };
    // The first member of an archive lists every symbol: a count, that many offsets, the names.
    let Some(n) = b.get(68..72).map(|n| u32::from_be_bytes([n[0], n[1], n[2], n[3]]) as usize) else { return };
    let Some(names) = b.get(72usize.saturating_add(n.saturating_mul(4))..) else { return };
    for name in names.split(|c| *c == 0).take(n) {
        let Some((base, size)) = std::str::from_utf8(name).ok().and_then(|s| s.strip_prefix("__imp__")).and_then(|s| s.rsplit_once('@')) else { continue };
        if let Ok(size) = size.parse::<u32>() {
            out.entry(base.to_string()).or_insert(size);
        }
    }
}

//! Partial re-assembly (instruction matching): a program taken apart into one GNU assembler file
//! per function, its other bytes copied from the original by `.incbin`, and a linker script that
//! puts every piece back at its address and file offset, so assembling and linking the files gives
//! the original back, byte for byte.
//!
//! This module only writes text; running the assembler and checking the result is the caller's.
//! Instructions the caller found not to assemble back to their bytes are written as bytes
//! ([`Options::as_bytes`]); with [`Options::labels`] every instruction gets a symbol, so a build
//! shows where each landed and which ones changed.

use craft_anything_disasm::decode::{self, Flow, Kind};
use craft_anything_disasm::gas::{self, Use};
use craft_anything_disasm::{Image, Mode, Program};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

/// The most files one split writes (functions and pieces), so a hostile program can't make
/// millions of files.
pub const MAX_PIECES: usize = 200_000;
/// A gap inside code at least this long is copied with `.incbin` rather than written as bytes.
const INCBIN_GAP: u64 = 256;
/// Most bytes written per `.byte` line.
const BYTES_PER_LINE: usize = 16;
/// The file only the moved build assembles: what fills the code's old place.
pub const MOVED_FILE: &str = "asm/moved.s";
/// The file of absolute symbols: addresses outside the code.
pub const ABS_FILE: &str = "asm/abs.s";

/// A field of the file written as an expression rather than its bytes: a header field, a
/// relocation's addend, a pointer in data. `text` assembles to the original bytes where the code
/// is where it was; `moved` is what the moved build writes instead, when it differs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub width: u8,
    pub text: String,
    pub moved: Option<String>,
}

/// How to make the assembly location-portable: what the container proves about its addresses,
/// and the moved build's padding.
#[derive(Debug, Clone, Default)]
pub struct Portable {
    pub facts: crate::reasm_portable::Facts,
    /// Bytes of padding after every function in the moved build.
    pub pad: u64,
}

/// How to write a split.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Instructions (by address) to write as their bytes: the caller found their text doesn't
    /// assemble back to them.
    pub as_bytes: BTreeSet<u64>,
    /// Put a symbol `i_<address>` before every instruction, so a linked build shows where each
    /// instruction landed.
    pub labels: bool,
    /// Function ranges known to be code (start, length), such as an ELF program's unwind records:
    /// what the analysis didn't reach inside them is decoded one instruction after another.
    pub extents: Vec<(u64, u64)>,
    /// Where a function starts for sure: nothing decoded before one runs across it, as a table read
    /// as code may.
    pub sure: BTreeSet<u64>,
    /// The original as the assembly files name it for `.incbin` (relative to where the assembler
    /// runs).
    pub original: String,
    /// Write every proven address as a symbol, so the code can move (and a moved build).
    pub portable: Option<Portable>,
}

/// What a piece of the file is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PieceKind {
    /// A function's file: its instructions and the bytes up to the next function.
    Function { entry: u64 },
    /// Code-section bytes before the first function.
    Head,
    /// Bytes copied from the original as they are (headers, data, anything not code).
    Copied,
}

/// One piece of the file, in file order: the pieces cover the whole file without overlap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Piece {
    /// File offset (where the linker puts it in the flat output).
    pub lma: u64,
    /// Address it runs at.
    pub vma: u64,
    pub len: u64,
    pub kind: PieceKind,
    /// The assembly file it is written in (relative to the split's folder).
    pub file: String,
    /// The input section it is assembled into.
    pub section: String,
    /// The output section of the linker script it belongs to.
    pub out: usize,
}

/// One function as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitFunction {
    pub name: String,
    pub entry: u64,
    /// Where it starts in the file.
    pub file_offset: u64,
    /// Where its file ends (the next function's entry, or the end of its code section).
    pub end: u64,
    pub file: String,
    /// Instructions written as text.
    pub insns: u32,
    /// Instructions written as bytes (no text assembles back to them).
    pub as_bytes: u32,
    /// Bytes in its range that aren't instructions found (padding, tables).
    pub data_bytes: u64,
    /// The function its last instruction runs on into ([`runs_on`]), when it does: the two are
    /// one function, or one that ends in another, and no compiled function ends so on its own.
    pub runs_into: Option<u64>,
}

/// An output section of the linker script: a run of pieces loaded together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutSection {
    pub name: String,
    pub vma: u64,
    pub lma: u64,
    pub len: u64,
    /// Whether its pieces are code.
    pub code: bool,
}

/// A program split into assembly.
#[derive(Debug, Clone)]
pub struct Split {
    pub mode: Mode,
    /// (path relative to the split's folder, text).
    pub files: Vec<(String, String)>,
    pub link_script: String,
    /// The moved build's linker script: the code in a new place, padded after every function.
    /// `None` when the program gets no moved build.
    pub moved_script: Option<String>,
    pub pieces: Vec<Piece>,
    pub sections: Vec<OutSection>,
    pub functions: Vec<SplitFunction>,
    /// Which instruction each (file, line) holds, for reading an assembler's errors.
    pub lines: BTreeMap<(String, usize), u64>,
    /// Every instruction written, by address: its length.
    pub insns: BTreeMap<u64, u8>,
    pub file_len: u64,
    /// What the split couldn't do, said plainly.
    pub notes: Vec<String>,
    /// Numbers written as numbers that may be addresses, with nothing proving it: (where, what).
    pub unproven: Vec<(u64, String)>,
    /// Instructions holding an address the moved build can't follow: (address, why).
    pub unportable: Vec<(u64, String)>,
    /// The bytes of code written as an address expression: address → width.
    pub address_fields: BTreeMap<u64, u8>,
    /// The bytes outside code written as an expression: file offset → width.
    pub data_fields: BTreeMap<u64, u8>,
    /// The absolute symbols the files use.
    pub absolutes: BTreeSet<u64>,
    /// Short branches between pieces (from, to): no padding goes between them in the moved build.
    pub ties: Vec<(u64, u64)>,
    /// Function ends the moved build leaves unpadded, as a short branch crosses them.
    pub unpadded: usize,
}

/// A name an assembler and linker accept, from a function's name.
pub fn symbol_name(name: &str, entry: u64) -> String {
    let clean: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' }).take(60).collect();
    let starts_ok = clean.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_');
    if clean.is_empty() || !starts_ok || clean.starts_with("i_") || clean.starts_with("L_") || clean.starts_with("A_") { format!("f_{entry:x}") } else { clean }
}

/// The instruction starts the analysis found, by address with their lengths: every block of every
/// function decoded from its start to its end. Where two overlap, the first wins.
pub fn instruction_starts(img: &Image, prog: &Program, extents: &[(u64, u64)]) -> BTreeMap<u64, u8> {
    starts_apart(img, prog, extents, &BTreeSet::new())
}

/// The same, with no instruction running across a start that's `sure`.
fn starts_apart(img: &Image, prog: &Program, extents: &[(u64, u64)], sure: &BTreeSet<u64>) -> BTreeMap<u64, u8> {
    let mut starts: BTreeMap<u64, u8> = BTreeMap::new();
    let Some(mode) = img.mode else { return starts };
    let mut blocks: Vec<(u64, u64)> = prog.functions.values().flat_map(|f| f.blocks.iter().map(|b| (b.start, b.end))).collect();
    blocks.sort_unstable();
    blocks.dedup();
    let mut covered_to = 0u64;
    for (start, end) in blocks {
        let mut at = start.max(covered_to);
        if at > start {
            // Resume only on an instruction boundary this block shares.
            if !starts.contains_key(&at) && at != covered_to {
                continue;
            }
        }
        while at < end {
            let Some(bytes) = img.read(at, mode.max_insn_len()) else { break };
            let Some(insn) = craft_anything_disasm::decode(mode, bytes, at, false) else { break };
            if insn.len == 0 || at + u64::from(insn.len) > end && !mode.delay_slots() {
                break;
            }
            let next = at + u64::from(insn.len);
            if starts.range(at..next).next().is_some_and(|(&a, _)| a != at) || sure.range(at + 1..next).next().is_some() {
                break;
            }
            starts.entry(at).or_insert(insn.len);
            at = next;
        }
        covered_to = covered_to.max(at);
    }
    fill_extents(img, mode, &mut starts, extents);
    starts
}

/// Inside the functions `extents` names (from the program's unwind records, say: code for sure),
/// decode the stretches the analysis didn't reach (a switch's cases it couldn't follow) one
/// instruction after another, until one doesn't decode or would overlap one found.
fn fill_extents(img: &Image, mode: Mode, starts: &mut BTreeMap<u64, u8>, extents: &[(u64, u64)]) {
    for &(s, len) in extents {
        let end = s.saturating_add(len);
        let mut at = s;
        while at < end {
            if let Some(&l) = starts.get(&at) {
                at += u64::from(l);
                continue;
            }
            // Inside an instruction found: move to the next one found.
            if starts.range(..at).next_back().is_some_and(|(&a, &l)| a + u64::from(l) > at) {
                match starts.range(at..end).next() {
                    Some((&n, _)) => {
                        at = n;
                        continue;
                    }
                    None => break,
                }
            }
            let Some(bytes) = img.read(at, mode.max_insn_len()) else { break };
            let Some(insn) = craft_anything_disasm::decode(mode, bytes, at, false) else {
                // Skip to the next instruction found, if any.
                match starts.range(at..end).next() {
                    Some((&n, _)) => {
                        at = n;
                        continue;
                    }
                    None => break,
                }
            };
            let next = at + u64::from(insn.len);
            if insn.len == 0 || next > end || starts.range(at + 1..next).next().is_some() {
                match starts.range(at + 1..end).next() {
                    Some((&n, _)) => {
                        at = n;
                        continue;
                    }
                    None => break,
                }
            }
            starts.insert(at, insn.len);
            at = next;
        }
    }
}

/// Where to look for more functions: in each gap the analysis left in a code section (code nothing
/// calls, such as a library's unused functions), the first byte after padding, when an instruction
/// decodes there and it isn't a jump table found. Only for a program whose sections say which
/// bytes are code: in a raw image (a cartridge) most gaps are data.
pub fn gap_seeds(img: &Image, prog: &Program, extents: &[(u64, u64)], max: usize) -> Vec<u64> {
    let Some(mode) = img.mode else { return Vec::new() };
    if img.bin.format == craft_anything_formats::Format::Raw {
        return Vec::new();
    }
    let starts = instruction_starts(img, prog, extents);
    let tables: Vec<(u64, u64)> =
        prog.functions.values().flat_map(|f| f.jump_tables.iter().map(|t| (t.table, t.table + u64::from(t.entry_size) * t.targets.len() as u64))).collect();
    let in_table = |a: u64| tables.iter().any(|&(s, e)| a >= s && a < e);
    // Padding: int3 and nop bytes, a multi-byte nop, or a zero.
    let padding = |a: u64| -> u64 {
        match img.read(a, 1) {
            Some([b]) if mode.is_x86() && (*b == 0xCC || *b == 0x90) => 1,
            Some(_) if mode.is_x86() => img.decode(a, false).filter(|i| i.kind == craft_anything_disasm::Kind::Nop).map_or(0, |i| u64::from(i.len)),
            Some([0]) => 1,
            _ => 0,
        }
    };
    let skip = |mut g: u64, to: u64| -> u64 {
        while g < to {
            let p = padding(g);
            if p > 0 {
                g += p;
            } else if !g.is_multiple_of(mode.align()) {
                g += 1;
            } else {
                break;
            }
        }
        g
    };
    let mut seeds = Vec::new();
    for (_, addr, len) in code_ranges(img) {
        let end = addr + len;
        let mut at = addr;
        while at < end && seeds.len() < max {
            if let Some((&s, &l)) = starts.range(at..end).next() {
                if s == at {
                    at += u64::from(l);
                    continue;
                }
                // A gap from `at` to `s`.
                let g = skip(at, s);
                if g < s && !in_table(g) && img.decode(g, false).is_some_and(|i| g + u64::from(i.len) <= s) {
                    seeds.push(g);
                }
                at = s;
            } else {
                let g = skip(at, end);
                if g < end && !in_table(g) && img.decode(g, false).is_some() {
                    seeds.push(g);
                }
                break;
            }
        }
    }
    seeds
}

/// More functions: the code addresses the container proves a field holds (`names`: a relocated
/// pointer in data, a pointer operand), where no instruction found starts or runs and an
/// instruction decodes, outside jump tables; at most `max`. Code reached only through a pointer
/// (FDNY's D3DDrv.dll: the C runtime's floating-point set-up, called through `_FPinit`) was left
/// as bytes, and the relative calls in it kept their old distances when the moved build moved
/// what they call, so the DLL failed to start.
pub fn pointer_seeds(img: &Image, prog: &Program, extents: &[(u64, u64)], names: &BTreeSet<u64>, max: usize) -> Vec<u64> {
    if img.mode.is_none() || img.bin.format == craft_anything_formats::Format::Raw {
        return Vec::new();
    }
    let starts = instruction_starts(img, prog, extents);
    let tables: Vec<(u64, u64)> =
        prog.functions.values().flat_map(|f| f.jump_tables.iter().map(|t| (t.table, t.table + u64::from(t.entry_size) * t.targets.len() as u64))).collect();
    let in_code: Vec<(u64, u64)> = code_ranges(img).into_iter().map(|(_, a, l)| (a, a + l)).collect();
    names
        .iter()
        .copied()
        .filter(|&a| in_code.iter().any(|&(s, e)| a >= s && a < e))
        .filter(|&a| !tables.iter().any(|&(s, e)| a >= s && a < e))
        // Not where a found instruction starts or runs.
        .filter(|&a| starts.range(..=a).next_back().is_none_or(|(&s, &l)| a >= s + u64::from(l)))
        .filter(|&a| img.decode(a, false).is_some())
        .take(max)
        .collect()
}

/// The Thumb functions found code names: words its PC-relative loads read (a literal pool) that
/// point into the program with the Thumb bit set, where a Thumb instruction decodes. That is how
/// ARM code reaches Thumb code (`ldr r0, =f+1; bx r0`) and how Thumb code passes a function by
/// pointer. The odd addresses, as the analysis takes them, at most `max`.
pub fn loaded_thumb_pointers(img: &Image, prog: &Program, max: usize) -> Vec<u64> {
    let Some(mode) = img.mode else { return Vec::new() };
    let mut v = BTreeSet::new();
    for (&a, &l) in &instruction_starts(img, prog, &[]) {
        let Some(insn) = img.read(a, usize::from(l)).and_then(|b| craft_anything_disasm::decode(mode, b, a, false)) else { continue };
        for &r in &insn.refs {
            let Some(&[b0, b1, b2, b3]) = img.read(r, 4) else { continue };
            let w = u64::from(u32::from_le_bytes([b0, b1, b2, b3]));
            if w & 1 == 1 && img.read(w & !1, 4).is_some_and(|b| craft_anything_disasm::decode(Mode::T32, b, w & !1, false).is_some()) {
                v.insert(w);
                if v.len() >= max {
                    return v.into_iter().collect();
                }
            }
        }
    }
    v.into_iter().collect()
}

/// The file's code sections: (file offset, address, length), in file order without overlap.
fn code_ranges(img: &Image) -> Vec<(u64, u64, u64)> {
    let mut v: Vec<(u64, u64, u64)> = img
        .bin
        .sections
        .iter()
        .filter(|s| s.exec && s.alloc && s.file_size > 0)
        .filter_map(|s| Some((s.file_offset?, s.addr, s.file_size.min(s.size.max(s.file_size)))))
        .collect();
    v.sort_unstable();
    let mut out: Vec<(u64, u64, u64)> = Vec::new();
    for (off, addr, len) in v {
        let file_len = img.data.len() as u64;
        if off >= file_len {
            continue;
        }
        let len = len.min(file_len - off);
        if out.last().is_some_and(|&(o, _, l)| off < o + l) {
            continue;
        }
        out.push((off, addr, len));
    }
    out
}

/// Address of each file offset that a mapped (allocated, file-backed) section holds, for copied
/// pieces: (file offset, address, length).
fn mapped_ranges(img: &Image) -> Vec<(u64, u64, u64)> {
    let mut v: Vec<(u64, u64, u64)> =
        img.bin.sections.iter().filter(|s| s.alloc && s.file_size > 0).filter_map(|s| Some((s.file_offset?, s.addr, s.file_size))).collect();
    v.sort_unstable();
    v
}

/// The address file offset `off` loads at, or `None` for bytes no segment loads.
fn copied_vma(mapped: &[(u64, u64, u64)], off: u64) -> Option<u64> {
    mapped.iter().find(|&&(o, _, l)| off >= o && off - o < l).map(|&(o, a, _)| a + (off - o))
}

/// A function to write: its entry, the analysis that found it, and its name.
type Found = (u64, usize, String);

/// One analysis of the file in one instruction set, and where its instructions start.
#[derive(Clone, Copy)]
struct Part<'a> {
    img: &'a Image,
    prog: &'a Program,
    mode: Mode,
    starts: &'a BTreeMap<u64, u8>,
}

/// Where a piece is: its address, file offset and length.
#[derive(Clone, Copy)]
struct Span {
    vma: u64,
    lma: u64,
    len: u64,
}

/// A code piece to write: where it is, which code section it is in, and its function (none: the
/// bytes before a section's first function).
struct Plan {
    span: Span,
    section: usize,
    folder: String,
    func: Option<Found>,
}

/// The assembler directive for a field `width` bytes wide.
/// Whether an instruction is a MIPS `j`, `jal` or `jalx`: its target is the address's low bits
/// within the 256 MiB region, not a distance, so its bytes change when the code moves even when
/// the target moves with it (a function calling its own start).
fn region_jump(mode: Mode, bytes: &[u8]) -> bool {
    let Some(&[b0, b1, b2, b3]) = bytes.get(..4).and_then(|b| <&[u8; 4]>::try_from(b).ok()) else { return false };
    let word = match mode {
        Mode::Mips32 | Mode::Mips64 => u32::from_be_bytes([b0, b1, b2, b3]),
        Mode::Mips32El | Mode::Mips64El => u32::from_le_bytes([b0, b1, b2, b3]),
        _ => return false,
    };
    matches!(word >> 26, 2 | 3 | 29)
}

fn directive(width: u8) -> &'static str {
    match width {
        1 => ".byte",
        2 => ".short",
        4 => ".long",
        _ => ".quad",
    }
}

/// A field's lines: its text, or both texts when the moved build writes another.
fn field_lines(f: &Field) -> String {
    match &f.moved {
        Some(m) => format!(".ifdef MOVED\n\t{m}\n.else\n\t{}\n.endif\n", f.text),
        None => format!("\t{}\n", f.text),
    }
}

/// A little-endian value of `width` bytes at `addr`.
fn value_at(img: &Image, addr: u64, width: u8) -> Option<u64> {
    let b = img.read(addr, usize::from(width))?;
    let mut v = [0u8; 8];
    v[..b.len().min(8)].copy_from_slice(&b[..b.len().min(8)]);
    Some(u64::from_le_bytes(v))
}

/// The file offset of address `a`, where a mapped section holds it.
fn offset_of(mapped: &[(u64, u64, u64)], a: u64) -> Option<u64> {
    mapped.iter().find(|&&(_, va, l)| a >= va && a - va < l).map(|&(o, va, _)| o + (a - va))
}

/// How a portable split names addresses.
struct Naming {
    /// Code address ranges (start, end), sorted.
    code: Vec<(u64, u64)>,
    /// Code piece starts → (end, analysis index).
    pieces: BTreeMap<u64, (u64, usize)>,
    /// Which analyses are Thumb.
    thumb_parts: Vec<bool>,
    /// Addresses that get a label.
    needs: BTreeSet<u64>,
    /// Proven address fields: address → width.
    sites: BTreeMap<u64, u8>,
    /// Fields by file offset.
    fields: BTreeMap<u64, Field>,
    /// Absolute symbols named.
    absolutes: RefCell<BTreeSet<u64>>,
    /// x86 relative calls and jumps in bytes no instruction found covers (code reached only some
    /// way the analysis didn't follow): their 32-bit distance's address → the piece they reach.
    /// Written as distances to that piece's label, so they follow it when code moves; copied,
    /// they kept their old distances and FDNY's moved game crashed.
    branches: BTreeMap<u64, u64>,
}

impl Naming {
    fn in_code(&self, a: u64) -> bool {
        let i = self.code.partition_point(|&(s, _)| s <= a);
        i > 0 && a < self.code[i - 1].1
    }

    fn thumb(&self, a: u64) -> bool {
        self.pieces.range(..=a).next_back().is_some_and(|(_, &(end, part))| a < end && self.thumb_parts.get(part).copied().unwrap_or(false))
    }

    /// The symbol for address `a`: a label in code, else an absolute symbol.
    fn sym(&self, a: u64) -> String {
        if self.in_code(a) {
            format!("L_{a:x}")
        } else {
            self.absolutes.borrow_mut().insert(a);
            format!("A_{a:x}")
        }
    }

    /// An expression for a stored address `w` (a pointer in data), with the Thumb bit as stored:
    /// a Thumb label's value has it.
    fn word(&self, w: u64) -> String {
        let t = w & !1;
        if self.in_code(t) && self.thumb(t) { if w & 1 == 1 { format!("L_{t:x}") } else { format!("L_{t:x} - 1") } } else { self.sym(w) }
    }

    /// The address a stored word names: without the Thumb bit where it points at Thumb code.
    fn target(&self, w: u64) -> u64 {
        if self.in_code(w & !1) && self.thumb(w & !1) { w & !1 } else { w }
    }
}

struct Writer<'a> {
    parts: Vec<Part<'a>>,
    opts: &'a Options,
    naming: Option<Naming>,
    split: Split,
    /// Writing bytes no segment loads: they have no address, so no address-keyed event applies.
    unloaded: bool,
}

impl Writer<'_> {
    fn bytes_lines(&self, out: &mut String, lines: &mut usize, addr: u64, bytes: &[u8]) {
        for (i, chunk) in bytes.chunks(BYTES_PER_LINE).enumerate() {
            let _ = writeln!(out, "/* {:x} */{}", addr + (i * BYTES_PER_LINE) as u64, gas::bytes_line(chunk));
            *lines += 1;
        }
    }

    /// A label's lines: global, and a Thumb function where it is Thumb code (so the linker
    /// calls it without switching instruction set).
    fn label(&self, out: &mut String, lines: &mut usize, a: u64, thumb: bool) {
        let _ = writeln!(out, "\t.globl L_{a:x}");
        *lines += 1;
        if thumb {
            out.push_str("\t.thumb_func\n");
            *lines += 1;
        }
        let _ = writeln!(out, "L_{a:x}:");
        *lines += 1;
    }

    /// One code piece's file: instructions where the analysis found them, bytes elsewhere.
    fn code_file(&mut self, part: usize, file: &str, section: &str, symbol: Option<&str>, span: Span) -> (u32, u32, u64) {
        let Some(&Part { img, mode, starts, .. }) = self.parts.get(part).or(self.parts.first()) else { return (0, 0, 0) };
        let Span { vma, lma, len } = span;
        let thumb = mode == Mode::T32;
        let mut out = String::new();
        let mut lines = 0usize;
        let header = match symbol {
            Some(s) => format!("/* {s}: {vma:#x} to {:#x} (file offset {lma:#x}) */", vma + len),
            None => format!("/* code before the first function: {vma:#x} to {:#x} (file offset {lma:#x}) */", vma + len),
        };
        out.push_str(&header);
        out.push('\n');
        out.push_str(gas::prelude(mode).unwrap_or(""));
        let _ = writeln!(out, "\t.section {section},\"ax\"");
        lines += 2 + gas::prelude(mode).map_or(0, |p| p.lines().count());
        if let Some(s) = symbol {
            let _ = writeln!(out, "\t.globl {s}");
            lines += 1;
            if thumb && self.naming.is_some() {
                out.push_str("\t.thumb_func\n");
                lines += 1;
            }
            let _ = writeln!(out, "{s}:");
            lines += 1;
        }
        let end = vma + len;
        // Branch targets inside this piece get a local label.
        let insns: Vec<(u64, u8)> =
            starts.range(vma..end).map(|(&a, &l)| (a, l)).filter(|&(a, l)| a + u64::from(l) <= end && !self.data_over(img, mode, a, l)).collect();
        let inside: BTreeSet<u64> = insns.iter().map(|&(a, _)| a).collect();
        let mut targets: BTreeSet<u64> = BTreeSet::new();
        // (address, length, text, address fields named in it)
        let mut texts: Vec<(u64, u8, Option<String>)> = Vec::with_capacity(insns.len());
        for &(a, l) in &insns {
            let bytes = img.read(a, usize::from(l)).unwrap_or(&[]);
            let decoded = craft_anything_disasm::decode(mode, bytes, a, false);
            let flow_target = decoded.as_ref().and_then(|i| match i.flow {
                craft_anything_disasm::Flow::Jump { target } | craft_anything_disasm::Flow::Cond { target } | craft_anything_disasm::Flow::Call { target } => {
                    Some(target)
                }
                _ => None,
            });
            let xf = gas::x86_fields(mode, bytes, a);
            let naming = self.naming.as_ref();
            let site = |f: &gas::AddrField| naming.is_some_and(|n| n.sites.contains_key(&(a + u64::from(f.offset))));
            // The names this instruction's text must hold for the code to move.
            let mut required: Vec<String> = Vec::new();
            if let Some(n) = naming {
                for f in &xf {
                    match f.kind {
                        gas::FieldKind::Branch { target } if !inside.contains(&target) => required.push(n.sym(target)),
                        gas::FieldKind::IpRel { target } => required.push(n.sym(target)),
                        gas::FieldKind::Value { value } if site(f) => required.push(n.sym(value)),
                        _ => {}
                    }
                }
                if !mode.is_x86()
                    && let Some(t) = flow_target.filter(|t| !inside.contains(t))
                {
                    required.push(n.sym(t));
                }
            }
            // An ARM or Thumb branch (not a call) to another piece, named by number, is measured
            // by an assembler from its own section: bytes, unless the target is a symbol.
            let far_branch = naming.is_none()
                && matches!(mode, Mode::A32 | Mode::T32)
                && decoded.as_ref().is_some_and(|i| {
                    matches!(i.flow, craft_anything_disasm::Flow::Jump { target } | craft_anything_disasm::Flow::Cond { target } if !inside.contains(&target))
                });
            // A byte- or word-wide branch to no code is bytes decoded as code: written as bytes, so
            // it keeps them (see bytes_with_addresses).
            let junk_branch =
                naming.is_some_and(|n| xf.iter().any(|f| matches!(f.kind, gas::FieldKind::Branch { target } if f.size < 4 && !n.in_code(target))));
            let text = if self.opts.as_bytes.contains(&a) || bytes.len() != usize::from(l) || far_branch || junk_branch {
                None
            } else {
                let name = |t: u64, u: Use| -> Option<String> {
                    match u {
                        Use::Branch if inside.contains(&t) => Some(format!(".L_{t:x}")),
                        Use::Branch => naming.map(|n| n.sym(t)),
                        Use::Memory | Use::Immediate => {
                            let n = naming?;
                            xf.iter()
                                .any(|f| match f.kind {
                                    gas::FieldKind::IpRel { target } => target == t,
                                    gas::FieldKind::Value { value } => value == t && site(f),
                                    gas::FieldKind::Branch { .. } => false,
                                })
                                .then(|| n.sym(t))
                        }
                    }
                };
                gas::line(mode, bytes, a, &name)
                    .filter(|line| line.len == usize::from(l))
                    .map(|line| line.text)
                    // A name the text left out would keep the old address when the code moves.
                    .filter(|t| required.iter().all(|r| t.contains(r.as_str())))
            };
            if text.is_some()
                && let Some(target) = flow_target
                && inside.contains(&target)
            {
                targets.insert(target);
            }
            if text.is_some() && naming.is_some() {
                for f in &xf {
                    let named = match f.kind {
                        gas::FieldKind::Branch { target } => !inside.contains(&target),
                        gas::FieldKind::IpRel { .. } => true,
                        gas::FieldKind::Value { .. } => site(f),
                    };
                    if named {
                        self.split.address_fields.insert(a + u64::from(f.offset), f.size);
                        // `loop` and `jecxz` reach no further than a byte says, written as text too.
                        if let gas::FieldKind::Branch { target } = f.kind
                            && f.size == 1
                        {
                            self.split.ties.push((a, target));
                        }
                    }
                }
                if !mode.is_x86() && (flow_target.is_some_and(|t| !inside.contains(&t)) || region_jump(mode, bytes)) {
                    self.split.address_fields.insert(a, l);
                }
            }
            texts.push((a, l, text));
        }
        let (mut written, mut as_bytes, mut data_bytes) = (0u32, 0u32, 0u64);
        let mut at = vma;
        for (a, l, text) in texts {
            if a > at {
                data_bytes += self.gap(img, &mut out, &mut lines, Span { vma: at, lma: lma + (at - vma), len: a - at });
            }
            if targets.contains(&a) {
                let _ = writeln!(out, ".L_{a:x}:");
                lines += 1;
            }
            if let Some(n) = &self.naming {
                if n.needs.contains(&a) {
                    let mut o = String::new();
                    let mut k = 0usize;
                    self.label(&mut o, &mut k, a, thumb);
                    out.push_str(&o);
                    lines += k;
                }
                // A label inside the instruction: its distance from the start.
                let mid: Vec<u64> = n.needs.range(a + 1..a + u64::from(l)).copied().collect();
                for m in mid {
                    let _ = writeln!(out, "\t.globl L_{m:x}\n\t.set L_{m:x}, . + {}", m - a);
                    lines += 2;
                }
            }
            if self.opts.labels {
                let _ = writeln!(out, "i_{a:x}:");
                lines += 1;
            }
            match text {
                Some(t) => {
                    let _ = writeln!(out, "/* {a:x} */{t}");
                    lines += 1;
                    self.split.lines.insert((file.to_string(), lines), a);
                    written += 1;
                }
                None => {
                    let bytes = img.read(a, usize::from(l)).unwrap_or(&[]).to_vec();
                    // The instruction's text stays beside its bytes, for the person reading it.
                    let said = gas::line(mode, &bytes, a, &|_, _| None).map(|l| l.text.trim().replace("*/", "* /")).unwrap_or_default();
                    let body = self.bytes_with_addresses(mode, &bytes, a, &inside);
                    let _ = writeln!(out, "/* {a:x} */{body} /* {said} */");
                    lines += 1;
                    self.split.lines.insert((file.to_string(), lines), a);
                    as_bytes += 1;
                }
            }
            self.split.insns.insert(a, l);
            at = a + u64::from(l);
        }
        if end > at {
            data_bytes += self.gap(img, &mut out, &mut lines, Span { vma: at, lma: lma + (at - vma), len: end - at });
        }
        self.split.files.push((file.to_string(), out));
        (written, as_bytes, data_bytes)
    }

    /// An instruction written as its bytes; in a portable split, an x86 field that holds an
    /// address (a branch's or RIP-relative distance, a relocated value) is written as an
    /// expression of the same width, so it follows the code. Another processor's branch to
    /// another piece can't be: it is listed as not portable.
    fn bytes_with_addresses(&mut self, mode: Mode, bytes: &[u8], a: u64, inside: &BTreeSet<u64>) -> String {
        let Some(n) = &self.naming else { return gas::bytes_line(bytes) };
        if !mode.is_x86() {
            let far = craft_anything_disasm::decode(mode, bytes, a, false).is_some_and(|i| match i.flow {
                craft_anything_disasm::Flow::Jump { target } | craft_anything_disasm::Flow::Cond { target } | craft_anything_disasm::Flow::Call { target } => {
                    !inside.contains(&target)
                }
                _ => false,
            });
            if far {
                self.split.unportable.push((a, "a branch to another function written as bytes".into()));
            }
            return gas::bytes_line(bytes);
        }
        let len = bytes.len();
        let mut parts: Vec<String> = Vec::new();
        let mut cur = 0usize;
        let mut fields = gas::x86_fields(mode, bytes, a);
        fields.sort_by_key(|f| f.offset);
        for f in fields {
            let (off, size) = (usize::from(f.offset), usize::from(f.size));
            if off < cur || off + size > len {
                continue;
            }
            let trailing = len - off - size;
            let expr = match f.kind {
                // A byte- or word-wide branch to no code is bytes decoded as code (Tomb Raider II's
                // text read as `data16 jb 0x5731`): its target as a symbol was out of the field's
                // reach and the link failed, so it stays the bytes it was.
                gas::FieldKind::Branch { target } if f.size < 4 && !n.in_code(target) => None,
                gas::FieldKind::Branch { target } if !inside.contains(&target) => Some(format!("{} - . - {}", n.sym(target), size + trailing)),
                gas::FieldKind::IpRel { target } => Some(format!("{} - . - {}", n.sym(target), size + trailing)),
                gas::FieldKind::Value { value } if n.sites.contains_key(&(a + f.offset as u64)) => Some(n.word(value)),
                _ => None,
            };
            if let Some(e) = expr {
                // A byte-wide distance to another piece: the two stay together when code moves.
                if let gas::FieldKind::Branch { target } = f.kind
                    && f.size == 1
                {
                    self.split.ties.push((a, target));
                }
                if off > cur {
                    parts.push(gas::bytes_line(&bytes[cur..off]).trim_start().to_string());
                }
                parts.push(format!("{} {e}", directive(f.size)));
                self.split.address_fields.insert(a + f.offset as u64, f.size);
                cur = off + size;
            }
        }
        if parts.is_empty() {
            return gas::bytes_line(bytes);
        }
        if cur < len {
            parts.push(gas::bytes_line(&bytes[cur..]).trim_start().to_string());
        }
        format!("\t{}", parts.join("; "))
    }

    /// Bytes inside code that aren't instructions: written out, or copied when long; in a
    /// portable split, with the labels, fields and address fields inside them.
    fn gap(&mut self, img: &Image, out: &mut String, lines: &mut usize, span: Span) -> u64 {
        let Span { vma, lma, len } = span;
        let mut k = 0u64;
        // Labels from here on are still to write (each once).
        let mut labels_from = vma;
        while k < len {
            let e = self.next_event(vma + k, lma + k, len - k, Some(labels_from.max(vma + k))).unwrap_or(len - k) + k;
            if e > k {
                self.raw(img, out, lines, Span { vma: vma + k, lma: lma + k, len: e - k }, INCBIN_GAP);
            }
            if e >= len {
                break;
            }
            let label = labels_from <= vma + e;
            labels_from = vma + e + 1;
            k = e + self.event(img, out, lines, Span { vma: vma + e, lma: lma + e, len: len - e }, label, true);
        }
        len
    }

    /// Bytes as they are: `.incbin` when at least `incbin_from` long, else `.byte` lines.
    fn raw(&self, img: &Image, out: &mut String, lines: &mut usize, span: Span, incbin_from: u64) {
        let Span { vma, lma, len } = span;
        if len >= incbin_from {
            let _ = writeln!(out, "/* {vma:x} */\t.incbin \"{}\", {lma:#x}, {len:#x}", self.opts.original);
            *lines += 1;
        } else {
            let start = usize::try_from(lma).unwrap_or(usize::MAX);
            let end = start.saturating_add(usize::try_from(len).unwrap_or(0)).min(img.data.len());
            let bytes = img.data.get(start..end).unwrap_or(&[]).to_vec();
            self.bytes_lines(out, lines, vma, &bytes);
        }
    }

    /// Whether the instruction decoded at `a` (`l` bytes) is data read as code: a proven address
    /// field (a relocation's site) lies across it, or inside it where no address of its own is
    /// (a stack frame's description after its function, say). Written as an instruction, the
    /// address would stay a number and keep the old place when the code moves.
    fn data_over(&self, img: &Image, mode: Mode, a: u64, l: u8) -> bool {
        let Some(n) = self.naming.as_ref().filter(|_| !self.unloaded) else { return false };
        let end = a + u64::from(l);
        // A site starting up to 7 bytes before reaches in.
        n.sites.range(a.saturating_sub(7)..end).any(|(&s, &w)| {
            let s_end = s + u64::from(w);
            if s_end <= a {
                return false;
            }
            if s < a || s_end > end {
                return true;
            }
            mode.is_x86()
                && !gas::x86_fields(mode, img.read(a, usize::from(l)).unwrap_or(&[]), a)
                    .iter()
                    .any(|f| a + u64::from(f.offset) == s && f.size == w && matches!(f.kind, gas::FieldKind::Value { .. }))
        })
    }

    /// How far from (`vma`, `lma`), within `len`, the next field or address field is, or the next
    /// label at or after `labels_from`.
    fn next_event(&self, vma: u64, lma: u64, len: u64, labels_from: Option<u64>) -> Option<u64> {
        let n = self.naming.as_ref()?;
        let label = labels_from.and_then(|f| n.needs.range(f..vma + len).next().map(|&a| a - vma));
        let field = n.fields.range(lma..lma + len).next().map(|(&o, _)| o - lma);
        let site = if self.unloaded { None } else { n.sites.range(vma..vma + len).next().map(|(&a, _)| a - vma) };
        let branch = if self.unloaded { None } else { n.branches.range(vma..vma + len).next().map(|(&a, _)| a - vma) };
        [label, field, site, branch].into_iter().flatten().min()
    }

    /// What is at `at`: its label (when `labels`), then a field or an address field that fits in
    /// its length. How many bytes it wrote: none for a label alone.
    fn event(&mut self, img: &Image, out: &mut String, lines: &mut usize, at: Span, labels: bool, code: bool) -> u64 {
        let Span { vma, lma, len: left } = at;
        let Some(n) = &self.naming else { return left };
        if labels && n.needs.contains(&vma) {
            let thumb = n.thumb(vma);
            let mut o = String::new();
            let mut c = 0usize;
            self.label(&mut o, &mut c, vma, thumb);
            out.push_str(&o);
            *lines += c;
        }
        let Some(n) = &self.naming else { return left };
        if let Some(f) = n.fields.get(&lma).filter(|f| u64::from(f.width) <= left) {
            let (text, width) = (field_lines(f), f.width);
            *lines += text.matches('\n').count();
            out.push_str(&text);
            self.record(code, vma, lma, width);
            return u64::from(width);
        }
        if let Some(&w) = n.sites.get(&vma).filter(|&&w| !self.unloaded && u64::from(w) <= left)
            && let Some(v) = value_at(img, vma, w)
        {
            let _ = writeln!(out, "\t{} {}", directive(w), n.word(v));
            *lines += 1;
            self.record(code, vma, lma, w);
            return u64::from(w);
        }
        if let Some(&t) = n.branches.get(&vma).filter(|_| !self.unloaded && left >= 4) {
            let _ = writeln!(out, "\t.long L_{t:x} - . - 4");
            *lines += 1;
            self.record(code, vma, lma, 4);
            return 4;
        }
        // Only a label here: the bytes go on from it. Past a field or address field that didn't
        // fit, one byte at a time.
        if !n.fields.contains_key(&lma) && (self.unloaded || !n.sites.contains_key(&vma) && !n.branches.contains_key(&vma)) {
            return 0;
        }
        let start = usize::try_from(lma).unwrap_or(usize::MAX);
        let b = img.data.get(start..start + 1).unwrap_or(&[]).to_vec();
        self.bytes_lines(out, lines, vma, &b);
        1
    }

    /// An address field written as an expression: in code by address, elsewhere by file offset.
    fn record(&mut self, code: bool, vma: u64, lma: u64, width: u8) {
        if code {
            self.split.address_fields.insert(vma, width);
        } else {
            self.split.data_fields.insert(lma, width);
        }
    }

    /// A copied piece: `.incbin` of the original, with its fields and address fields written as
    /// expressions in a portable split.
    fn copied(&mut self, img: &Image, out: &mut String, span: Span) {
        let Span { vma, lma, len } = span;
        let mut lines = 0usize;
        let mut k = 0u64;
        while k < len {
            let e = self.next_event(vma + k, lma + k, len - k, None).unwrap_or(len - k) + k;
            if e > k {
                self.raw(img, out, &mut lines, Span { vma: vma + k, lma: lma + k, len: e - k }, 1);
            }
            if e >= len {
                break;
            }
            k = e + self.event(img, out, &mut lines, Span { vma: vma + e, lma: lma + e, len: len - e }, false, false).max(1);
        }
    }
}

/// The x86 `call rel32` and `jmp rel32` in [`start`, `end`)'s bytes that no instruction found
/// covers, whose target is another piece's start, into `n.branches`. Only a whole piece's start
/// counts, so bytes that only look like a branch (data) are very unlikely to be taken for one.
fn gap_branches(img: &Image, starts: &BTreeMap<u64, u8>, start: u64, end: u64, n: &mut Naming) {
    let covered = |a: u64| starts.range(..=a).next_back().is_some_and(|(&s, &l)| a < s + u64::from(l));
    let mut a = start;
    while a + 5 <= end {
        if covered(a) {
            a = starts.range(..=a).next_back().map_or(a + 1, |(&s, &l)| s + u64::from(l));
            continue;
        }
        let Some(&[op, b0, b1, b2, b3]) = img.read(a, 5) else { break };
        if (op == 0xE8 || op == 0xE9) && !(a + 1..a + 5).any(covered) && n.sites.range(a.saturating_sub(7)..a + 5).next().is_none() {
            let target = (a + 5).wrapping_add_signed(i64::from(i32::from_le_bytes([b0, b1, b2, b3])));
            if n.pieces.contains_key(&target) && !(start..end).contains(&target) {
                n.branches.insert(a + 1, target);
                a += 5;
                continue;
            }
        }
        a += 1;
    }
}

/// Whether running off the end of [`vma`, `vma + len`) can happen: its last instruction, past any
/// trailing `nop`s, isn't a return, jump or stop (it falls into the next function, or the end
/// isn't an instruction at all). Padding goes only after a function this says can't.
fn may_fall_out(img: &Image, mode: Mode, insns: &BTreeMap<u64, u8>, vma: u64, len: u64) -> bool {
    let mut end = vma + len;
    while let Some((&a, &l)) = insns.range(vma..end).next_back() {
        // Bytes after the last instruction written are padding (nops, int3) or can't be told.
        let mut at = a + u64::from(l);
        while at < end {
            let bytes = img.read(at, (end - at).min(16) as usize).unwrap_or(&[]);
            match decode::decode(mode, bytes, at, false) {
                Some(i) if (i.kind == Kind::Nop || i.flow == Flow::Stop) && i.len > 0 => at += u64::from(i.len),
                _ => return true,
            }
        }
        if at != end {
            return true;
        }
        let Some(i) = img.read(a, usize::from(l)).and_then(|b| decode::decode(mode, b, a, false)) else { return true };
        match i.flow {
            Flow::Return | Flow::Jump { .. } | Flow::IndirectJump { .. } | Flow::Stop => return false,
            Flow::Next if i.kind == Kind::Nop => end = a,
            _ => return true,
        }
    }
    true
}

/// Whether a function whose instructions (address and length, in order) are `insns` surely runs on
/// past its end at `end`, where the next one starts: its last instruction is right against it and
/// isn't a return, a jump, a stop, or a call that doesn't come back. Where there is a delay slot,
/// the instruction before the last decides. `never_returns` says whether the call at an address
/// doesn't come back; where it can't say, or the end is padding or data, this is false.
/// [`may_fall_out`] is the other side of it: whether running on can't be ruled out.
pub fn runs_on<'a>(
    mode: Mode,
    insns: &[(u64, u8)],
    end: u64,
    read: &dyn Fn(u64, usize) -> Option<&'a [u8]>,
    never_returns: &dyn Fn(u64) -> Option<bool>,
) -> bool {
    let at = |i: usize| {
        let &(a, l) = insns.get(i)?;
        decode::decode(mode, read(a, usize::from(l))?, a, false)
    };
    let Some(mut last) = insns.len().checked_sub(1) else { return false };
    if insns.get(last).is_none_or(|&(a, l)| a + u64::from(l) != end) {
        return false;
    }
    // `nop`s before the next function line it up: what is before them decides.
    while at(last).is_some_and(|i| i.kind == Kind::Nop) {
        let Some(before) = last.checked_sub(1) else { return false };
        last = before;
    }
    let leaves = |i: usize| -> Option<bool> {
        let insn = at(i)?;
        Some(match insn.flow {
            // A conditional return or jump (ARM's `bxeq lr`) runs on when it isn't taken.
            Flow::Return | Flow::Jump { .. } | Flow::IndirectJump { .. } => insn.cond.is_none(),
            Flow::Stop => true,
            Flow::Next | Flow::Cond { .. } => false,
            Flow::Call { .. } | Flow::IndirectCall { .. } => never_returns(insn.addr)?,
        })
    };
    if mode.delay_slots()
        && let Some(before) = last.checked_sub(1)
        && at(before).is_some_and(|i| i.flow != Flow::Next)
    {
        last = before;
    }
    leaves(last) == Some(false)
}

/// The code address ranges of `img`: (start, end), sorted.
pub fn code_spans(img: &Image) -> Vec<(u64, u64)> {
    let mut v: Vec<(u64, u64)> = code_ranges(img).into_iter().map(|(_, a, l)| (a, a + l)).collect();
    v.sort_unstable();
    v
}

/// Split `img` (analysed as `prog`) into assembly. `Err` says why it can't be (a processor whose
/// instructions this can't write, too many pieces).
pub fn split(img: &Image, prog: &Program, opts: &Options) -> Result<Split, String> {
    split_modes(&[(img, prog)], opts)
}

/// [`split`] with the same file analysed in several instruction sets (ARM and Thumb): each
/// function is written in the set of the analysis that found it, the first one's where two found
/// the same entry. The first analysis says where code and data are.
pub fn split_modes(analyses: &[(&Image, &Program)], opts: &Options) -> Result<Split, String> {
    let Some(&(img, _)) = analyses.first() else { return Err("nothing to split".into()) };
    let mut modes = Vec::new();
    for (i, _) in analyses {
        let mode = i.mode.ok_or_else(|| format!("{} code can't be decoded here", i.bin.arch_name))?;
        if !gas::supports(mode) {
            return Err(format!("{} instructions can't be written as assembly yet (x86, x86_64, ARM, Thumb and MIPS can)", mode.name()));
        }
        modes.push(mode);
    }
    let mode = modes[0];
    let all_starts: Vec<BTreeMap<u64, u8>> = analyses.iter().map(|(i, p)| starts_apart(i, p, &opts.extents, &opts.sure)).collect();
    // Each function entry, with the analysis that found it.
    let mut found: BTreeMap<u64, (usize, String)> = BTreeMap::new();
    for (k, (_, p)) in analyses.iter().enumerate() {
        for (&e, f) in &p.functions {
            if all_starts[k].contains_key(&e) {
                found.entry(e).or_insert((k, f.name.clone()));
            }
        }
    }
    let file_len = img.data.len() as u64;
    let code = code_ranges(img);
    let mapped = mapped_ranges(img);
    // The code pieces: one per function, and the bytes before a section's first function.
    let mut plan: Vec<Plan> = Vec::new();
    let mut copied: Vec<(u64, u64)> = Vec::new();
    let mut at = 0u64;
    for (ci, &(off, addr, len)) in code.iter().enumerate() {
        if off > at {
            copied.push((at, off - at));
        }
        let folder = format!("asm/{}", section_folder(img, addr, ci));
        let entries: Vec<Found> = found.range(addr..addr + len).map(|(&e, (k, n))| (e, *k, n.clone())).collect();
        let mut bounds: Vec<(u64, Option<Found>)> = Vec::new();
        if entries.first().is_none_or(|(e, _, _)| *e > addr) {
            bounds.push((addr, None));
        }
        for f in entries {
            bounds.push((f.0, Some(f)));
        }
        for i in 0..bounds.len() {
            let start = bounds[i].0;
            let next = bounds.get(i + 1).map_or(addr + len, |b| b.0);
            if plan.len() >= MAX_PIECES {
                return Err(format!("the program has more than {MAX_PIECES} pieces to write"));
            }
            plan.push(Plan {
                span: Span { vma: start, lma: off + (start - addr), len: next - start },
                section: ci,
                folder: folder.clone(),
                func: bounds[i].1.take(),
            });
        }
        at = off + len;
    }
    if at < file_len {
        copied.push((at, file_len - at));
    }
    let parts: Vec<Part> = analyses.iter().zip(&modes).zip(&all_starts).map(|(((i, p), &m), s)| Part { img: i, prog: p, mode: m, starts: s }).collect();
    let mut unproven: Vec<(u64, String)> = Vec::new();
    let naming = opts.portable.as_ref().map(|port| naming_for(&parts, &plan, &found, &mapped, port, &mut unproven));
    let mut w = Writer {
        parts,
        opts,
        naming,
        split: Split {
            mode,
            files: Vec::new(),
            link_script: String::new(),
            moved_script: None,
            pieces: Vec::new(),
            sections: Vec::new(),
            functions: Vec::new(),
            lines: BTreeMap::new(),
            insns: BTreeMap::new(),
            file_len,
            notes: Vec::new(),
            unproven,
            unportable: Vec::new(),
            address_fields: BTreeMap::new(),
            data_fields: BTreeMap::new(),
            absolutes: BTreeSet::new(),
            ties: Vec::new(),
            unpadded: 0,
        },
        unloaded: false,
    };
    let mut used: BTreeSet<String> = BTreeSet::new();
    let mut pieces: Vec<Piece> = Vec::new();
    for p in &plan {
        let Span { vma: start, lma: piece_lma, len } = p.span;
        let section = format!(".p_{piece_lma:x}");
        match &p.func {
            Some((entry, part, name)) => {
                let mut sym = symbol_name(name, *entry);
                if !used.insert(sym.clone()) {
                    sym = format!("{sym}_{entry:x}");
                    used.insert(sym.clone());
                }
                let file = format!("{}/{entry:08x}_{}.s", p.folder, sym.chars().take(40).collect::<String>());
                let (insns, as_bytes, data_bytes) = w.code_file(*part, &file, &section, Some(&sym), p.span);
                w.split.functions.push(SplitFunction {
                    name: sym,
                    entry: *entry,
                    file_offset: piece_lma,
                    end: start + len,
                    file: file.clone(),
                    insns,
                    as_bytes,
                    data_bytes,
                    runs_into: None,
                });
                pieces.push(Piece { lma: piece_lma, vma: start, len, kind: PieceKind::Function { entry: *entry }, file, section, out: p.section });
            }
            None => {
                let file = format!("{}/head_{start:08x}.s", p.folder);
                w.code_file(0, &file, &section, None, p.span);
                pieces.push(Piece { lma: piece_lma, vma: start, len, kind: PieceKind::Head, file, section, out: p.section });
            }
        }
    }
    // Functions that run on into the next one, where the next is found in the same code section
    // and instruction set.
    for pair in plan.windows(2) {
        let [this, next] = pair else { continue };
        let (Some((entry, part, _)), Some((after, other, _))) = (&this.func, &next.func) else { continue };
        let end = this.span.vma + this.span.len;
        let (Some(p), true) = (w.parts.get(*part).copied(), part == other && this.section == next.section && end == *after) else { continue };
        let insns: Vec<(u64, u8)> = p.starts.range(this.span.vma..end).map(|(&a, &l)| (a, l)).collect();
        let f = p.prog.functions.get(entry);
        if runs_on(p.mode, &insns, end, &|a, l| p.img.read(a, l), &|site| p.prog.never_returns(f?, site))
            && let Some(s) = w.split.functions.iter_mut().find(|s| s.entry == *entry)
        {
            s.runs_into = Some(*after);
        }
    }
    let on: Vec<&SplitFunction> = w.split.functions.iter().filter(|f| f.runs_into.is_some()).collect();
    if !on.is_empty() {
        let named: Vec<String> = on.iter().take(10).map(|f| format!("{} at {:#x}", f.name, f.entry)).collect();
        let more = if on.len() > named.len() { format!(" and {} more", on.len() - named.len()) } else { String::new() };
        let note = format!(
            "{} functions run on into the next one (their last instruction isn't a return, a jump or a call that doesn't come back), so each is left in assembly: {}{more}.",
            on.len(),
            named.join(", ")
        );
        w.split.notes.push(note);
    }
    // Copied pieces: one per run of file bytes outside code, split where the mapping changes.
    let mut data = String::from("/* bytes copied from the original as they are: headers, data, everything that isn't code */\n");
    let mut copied_pieces = Vec::new();
    for (off, len) in copied {
        let mut cuts: BTreeSet<u64> = BTreeSet::from([off, off + len]);
        for &(o, _, l) in &mapped {
            for c in [o, o + l] {
                if c > off && c < off + len {
                    cuts.insert(c);
                }
            }
        }
        let cuts: Vec<u64> = cuts.into_iter().collect();
        for pair in cuts.windows(2) {
            let (s, e) = (pair[0], pair[1]);
            let section = format!(".p_{s:x}");
            let _ = writeln!(data, "\t.section {section},\"a\"");
            // Bytes no segment loads are named by their file offset.
            let loaded = copied_vma(&mapped, s);
            let vma = loaded.unwrap_or(s);
            w.unloaded = loaded.is_none();
            w.copied(img, &mut data, Span { vma, lma: s, len: e - s });
            w.unloaded = false;
            copied_pieces.push(Piece { lma: s, vma, len: e - s, kind: PieceKind::Copied, file: "asm/data.s".into(), section, out: 0 });
        }
    }
    w.split.files.push(("asm/data.s".into(), data));
    pieces.extend(copied_pieces);
    pieces.sort_by_key(|p| p.lma);
    // Output sections: runs of pieces whose address follows their file offset.
    let mut sections: Vec<OutSection> = Vec::new();
    for p in &mut pieces {
        let code = !matches!(p.kind, PieceKind::Copied);
        let joins = sections.last().is_some_and(|s| s.code == code && s.lma + s.len == p.lma && s.vma + s.len == p.vma);
        if joins {
            if let Some(s) = sections.last_mut() {
                s.len += p.len;
            }
        } else {
            sections.push(OutSection { name: format!(".o{}", sections.len()), vma: p.vma, lma: p.lma, len: p.len, code });
        }
        p.out = sections.len() - 1;
    }
    const DISCARD: &str =
        "  /DISCARD/ : { *(.comment) *(.note*) *(.ARM.attributes) *(.MIPS.abiflags) *(.reginfo) *(.pdr) *(.gnu.attributes) *(.mdebug*) *(.llvm_addrsig) }\n}\n";
    let mut script = String::from("/* Puts every piece back at its address (VMA) and file offset (AT) */\nSECTIONS\n{\n");
    for (i, s) in sections.iter().enumerate() {
        let _ = writeln!(script, "  {} {:#x} : AT({:#x}) {{", s.name, s.vma, s.lma);
        for p in pieces.iter().filter(|p| p.out == i) {
            let _ = writeln!(script, "    *({})", p.section);
        }
        script.push_str("  }\n");
    }
    script.push_str(DISCARD);
    w.split.link_script = script;
    if let Some(port) = &opts.portable
        && let Some((mvma, mlma)) = port.facts.moved_at
    {
        let moving = |p: &Piece| !matches!(p.kind, PieceKind::Copied) && port.facts.moving.iter().any(|&(s, e)| p.vma >= s && p.vma < e);
        let fill = if mode.is_x86() { 0xCC } else { 0 };
        let mut filler = String::from("/* The moved build: what fills the code's old place (assembled only for it) */\n");
        let mut script = String::from("/* The moved build: the code in a new place, padded after every function */\nSECTIONS\n{\n");
        for (i, s) in sections.iter().enumerate() {
            let _ = writeln!(script, "  {} {:#x} : AT({:#x}) {{", s.name, s.vma, s.lma);
            for p in pieces.iter().filter(|p| p.out == i) {
                if moving(p) && port.facts.keep_old {
                    let _ = writeln!(filler, "\t.section .f_{:x},\"ax\"\n\t.incbin \"{}\", {:#x}, {:#x}", p.lma, opts.original, p.lma, p.len);
                    let _ = writeln!(script, "    *(.f_{:x})", p.lma);
                } else if moving(p) {
                    let _ = writeln!(filler, "\t.section .f_{:x},\"ax\"\n\t.fill {:#x}, 1, {fill:#x}", p.lma, p.len);
                    let _ = writeln!(script, "    *(.f_{:x})", p.lma);
                } else {
                    let _ = writeln!(script, "    *({})", p.section);
                }
            }
            script.push_str("  }\n");
        }
        let _ = writeln!(script, "  .moved {mvma:#x} : AT({mlma:#x}) {{\n    __moved_start = .;");
        let crossed = |b: u64| w.split.ties.iter().any(|&(x, y)| x.min(y) < b && b <= x.max(y));
        let mut unpadded = 0;
        for p in pieces.iter().filter(|p| moving(p)) {
            let _ = writeln!(script, "    *({})", p.section);
            if matches!(p.kind, PieceKind::Function { .. }) && port.pad > 0 {
                if crossed(p.vma + p.len) || may_fall_out(img, mode, &w.split.insns, p.vma, p.len) {
                    unpadded += 1;
                } else {
                    let _ = writeln!(script, "    . += {:#x};", port.pad);
                }
            }
        }
        w.split.unpadded = unpadded;
        let _ = writeln!(script, "    __moved_end = .;\n    . = ALIGN({:#x});\n  }}", port.facts.moved_align.max(1));
        script.push_str("  __moved_vma = ADDR(.moved);\n  __moved_lma = LOADADDR(.moved);\n  __moved_size = __moved_end - __moved_start;\n");
        for a in &port.facts.script {
            let _ = writeln!(script, "  {a}");
        }
        script.push_str(DISCARD);
        w.split.moved_script = Some(script);
        w.split.files.push((MOVED_FILE.into(), filler));
    }
    if let Some(n) = &w.naming {
        let abs = n.absolutes.borrow();
        let mut text = String::from("/* Addresses outside the code, as symbols */\n");
        for a in abs.iter() {
            let _ = writeln!(text, "\t.globl A_{a:x}\n\t.set A_{a:x}, {a:#x}");
        }
        w.split.absolutes = abs.clone();
        drop(abs);
        w.split.files.push((ABS_FILE.into(), text));
    }
    w.split.pieces = pieces;
    w.split.sections = sections;
    if found.is_empty() {
        w.split.notes.push("No functions were found, so every byte is copied as it is".into());
    }
    if let Some(port) = &opts.portable {
        w.split.notes.extend(port.facts.notes.iter().cloned());
    }
    Ok(w.split)
}

/// Most numbers listed as possibly addresses.
const MAX_UNPROVEN: usize = 200_000;

/// What a portable split names: every address something proves (a branch target, a RIP-relative
/// operand, a relocated field, a literal the code loads that is a function, a switch table's
/// entry) gets a label in code or an absolute symbol elsewhere. Numbers that may be addresses
/// with nothing proving it go in `unproven`.
fn naming_for(
    parts: &[Part],
    plan: &[Plan],
    found: &BTreeMap<u64, (usize, String)>,
    mapped: &[(u64, u64, u64)],
    port: &Portable,
    unproven: &mut Vec<(u64, String)>,
) -> Naming {
    let mut code: Vec<(u64, u64)> = plan.iter().map(|p| (p.span.vma, p.span.vma + p.span.len)).collect();
    code.sort_unstable();
    let mut n = Naming {
        code,
        pieces: plan.iter().map(|p| (p.span.vma, (p.span.vma + p.span.len, p.func.as_ref().map_or(0, |f| f.1)))).collect(),
        thumb_parts: parts.iter().map(|p| p.mode == Mode::T32).collect(),
        needs: port.facts.names.clone(),
        sites: port.facts.sites.clone(),
        fields: port.facts.fields.clone(),
        absolutes: RefCell::new(BTreeSet::new()),
        branches: BTreeMap::new(),
    };
    let Some(first) = parts.first() else { return n };
    let img = first.img;
    let image_has = |a: u64| mapped.iter().any(|&(_, va, l)| a >= va && a - va < l);
    let note = |a: u64, why: &str, list: &mut Vec<(u64, String)>| {
        if list.len() < MAX_UNPROVEN {
            list.push((a, why.to_string()));
        }
    };
    for p in plan {
        n.needs.insert(p.span.vma);
    }
    for p in plan {
        let part = p.func.as_ref().map_or(0, |f| f.1);
        if let Some(&Part { img: pimg, mode, starts, .. }) = parts.get(part)
            && mode.is_x86()
        {
            gap_branches(pimg, starts, p.span.vma, p.span.vma + p.span.len, &mut n);
        }
    }
    for p in plan {
        let part = p.func.as_ref().map_or(0, |f| f.1);
        let Some(&Part { img: pimg, mode, starts, .. }) = parts.get(part) else { continue };
        for (&a, &l) in starts.range(p.span.vma..p.span.vma + p.span.len) {
            let Some(bytes) = pimg.read(a, usize::from(l)) else { continue };
            let Some(insn) = craft_anything_disasm::decode(mode, bytes, a, false) else { continue };
            if let craft_anything_disasm::Flow::Jump { target } | craft_anything_disasm::Flow::Cond { target } | craft_anything_disasm::Flow::Call { target } =
                insn.flow
                && n.in_code(target)
            {
                n.needs.insert(target);
            }
            for f in gas::x86_fields(mode, bytes, a) {
                match f.kind {
                    gas::FieldKind::IpRel { target } if n.in_code(target) => {
                        n.needs.insert(target);
                    }
                    gas::FieldKind::Value { value }
                        if mode == Mode::X32 && f.size == 4 && !n.sites.contains_key(&(a + u64::from(f.offset))) && n.in_code(value) =>
                    {
                        note(a, "a number that is the address of code, with no relocation to prove it one", unproven);
                    }
                    _ => {}
                }
            }
            if matches!(mode, Mode::A32 | Mode::T32) {
                // A literal the code loads: a function's address, or maybe some other address.
                for &r in &insn.refs {
                    let Some(w) = value_at(pimg, r, 4) else { continue };
                    let entry = if found.contains_key(&(w & !1)) { Some(w & !1) } else { None };
                    match (entry, offset_of(mapped, r)) {
                        (Some(t), Some(off)) => {
                            n.needs.insert(t);
                            let text = format!(".word {}", n.word(w));
                            n.fields.entry(off).or_insert(Field { width: 4, text, moved: None });
                        }
                        _ if image_has(w & !1) && w > 0xFFFF => note(r, "a literal that may be an address", unproven),
                        _ => {}
                    }
                }
            }
            if mode.is_mips() && bytes.len() == 4 {
                let word = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
                if word >> 26 == 0x0F {
                    let hi = u64::from(word & 0xFFFF) << 16;
                    if image_has(hi) || image_has(hi + 0xFFFF) {
                        note(a, "lui: the upper half of what may be an address", unproven);
                    }
                }
            }
        }
    }
    // A proven address field's value, and a switch table's entries.
    let site_values: Vec<u64> = n.sites.iter().filter_map(|(&s, &w)| value_at(img, s, w)).collect();
    for v in site_values {
        let t = n.target(v);
        if n.in_code(t) {
            n.needs.insert(t);
        }
    }
    for part in parts {
        for f in part.prog.functions.values() {
            for t in &f.jump_tables {
                let es = t.entry_size;
                for (i, &target) in t.entries.iter().enumerate() {
                    let at = t.table.wrapping_add(u64::from(es) * i as u64);
                    if n.sites.contains_key(&at) || !n.in_code(target) {
                        continue;
                    }
                    let (Some(off), Some(raw)) = (offset_of(mapped, at), value_at(part.img, at, es)) else { continue };
                    // An entry is the target's distance from the table, or the target itself.
                    let relative = (t.table as i64).wrapping_add(i64::from(raw as u32 as i32)) as u64 == target;
                    let text = match es {
                        4 if relative => format!(".long {} - . + {:#x}", n.sym(target), 4 * i),
                        4 if n.target(raw) == target => format!(".long {}", n.word(raw)),
                        8 if raw == target => format!(".quad {}", n.sym(target)),
                        _ => continue,
                    };
                    n.needs.insert(target);
                    n.fields.entry(off).or_insert(Field { width: es, text, moved: None });
                }
            }
        }
    }
    n
}

/// The folder a code section's files go in: its name, made safe, with its index.
fn section_folder(img: &Image, addr: u64, index: usize) -> String {
    let name = img.bin.sections.iter().find(|s| s.addr == addr && s.exec).map_or("code", |s| s.name.as_str());
    let clean: String = name.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').take(24).collect();
    if clean.is_empty() { format!("code{index}") } else { format!("{index}_{clean}") }
}

#[cfg(test)]
mod tests {
    use super::*;
    use craft_anything_disasm::{Limits, Program};
    use std::sync::Arc;

    /// Raw x86 code: f calls g, then a byte of padding, then g, then data.
    fn image() -> (Image, Program) {
        let mut code = vec![
            0x55, 0x89, 0xE5, // push ebp; mov ebp, esp
            0xE8, 0x04, 0x00, 0x00, 0x00, // call g (0x100c)
            0x5D, 0xC3, // pop ebp; ret
            0xCC, 0xCC, // padding
            0x31, 0xC0, // g: xor eax, eax
            0x74, 0x00, // je next
            0xC3, // ret
        ];
        code.extend([0xAA; 600]);
        let img = Image::raw_as(Arc::from(code), Mode::X32, 0x1000);
        let prog = match Program::analyze(&img, &Limits::default(), &craft_anything_disasm::NoControl) {
            Ok(p) => p,
            Err(e) => panic!("{e}"),
        };
        (img, prog)
    }

    #[test]
    fn the_pieces_cover_the_file_once_in_order() {
        let (img, prog) = image();
        let s = match split(&img, &prog, &Options { original: "original.bin".into(), ..Options::default() }) {
            Ok(s) => s,
            Err(e) => panic!("{e}"),
        };
        let mut at = 0;
        for p in &s.pieces {
            assert_eq!(p.lma, at, "{:?}", s.pieces);
            at += p.len;
        }
        assert_eq!(at, s.file_len);
        assert!(s.functions.iter().any(|f| f.entry == 0x100c), "{:?}", s.functions);
        // The call to g crosses pieces, so it stays a number; the branch inside g is a label.
        let g = s.files.iter().find(|(n, _)| n.contains("0000100c")).map(|(_, t)| t.clone()).unwrap_or_default();
        assert!(g.contains(".L_1010:") && g.contains("je .L_1010"), "{g}");
        // The long run of data is copied, not written out.
        assert!(s.files.iter().any(|(_, t)| t.contains(".incbin \"original.bin\"")));
    }

    #[test]
    fn instructions_asked_for_as_bytes_are_bytes() {
        let (img, prog) = image();
        let s = match split(&img, &prog, &Options { as_bytes: BTreeSet::from([0x1001]), labels: true, original: "o".into(), ..Options::default() }) {
            Ok(s) => s,
            Err(e) => panic!("{e}"),
        };
        let f = s.files.iter().find(|(n, _)| n.contains("00001000")).map(|(_, t)| t.clone()).unwrap_or_default();
        assert!(f.contains("/* 1001 */\t.byte 0x89, 0xe5") && f.contains("i_1001:"), "{f}");
        assert_eq!(s.functions.iter().find(|f| f.entry == 0x1000).map(|f| f.as_bytes), Some(1));
    }

    fn analysed(code: Vec<u8>, mode: Mode, base: u64, starts: &[u64], elf: bool) -> (Image, Program) {
        let mut img = Image::raw_as(Arc::from(code), mode, base);
        img.bin.function_starts.extend_from_slice(starts);
        if elf {
            img.bin.format = craft_anything_formats::Format::Elf;
        }
        let prog = match Program::analyze(&img, &Limits::default(), &craft_anything_disasm::NoControl) {
            Ok(p) => p,
            Err(e) => panic!("{e}"),
        };
        (img, prog)
    }

    #[test]
    fn a_gap_after_padding_starts_a_function() {
        // f: ret; then a three-byte nop as padding; then g, which nothing calls.
        let (img, prog) = analysed(vec![0xC3, 0x0F, 0x1F, 0x00, 0x31, 0xC0, 0xC3], Mode::X32, 0x1000, &[], true);
        assert_eq!(gap_seeds(&img, &prog, &[], 10), vec![0x1004]);
        // In a cartridge's raw image a gap is more often data: none.
        let (raw, rprog) = analysed(vec![0xC3, 0x0F, 0x1F, 0x00, 0x31, 0xC0, 0xC3], Mode::X32, 0x1000, &[], false);
        assert!(gap_seeds(&raw, &rprog, &[], 10).is_empty());
    }

    /// Code reached only through a pointer the container proves starts a function, so its
    /// calls are decoded and named rather than copied as bytes with their old distances (FDNY's
    /// D3DDrv.dll failed to start once its moved build moved what those calls reach).
    #[test]
    fn code_a_proven_pointer_reaches_starts_a_function() {
        // f: xor eax, eax; ret. g, which only a pointer reaches: call f; ret.
        let code = vec![0x31, 0xC0, 0xC3, 0xE8, 0xF8, 0xFF, 0xFF, 0xFF, 0xC3];
        let (img, prog) = analysed(code.clone(), Mode::X32, 0x1000, &[0x1000], true);
        let names: BTreeSet<u64> = [0x1000, 0x1001, 0x1003, 0x9000].into_iter().collect();
        // Not f, already found; not inside f's xor; not outside the code.
        assert_eq!(pointer_seeds(&img, &prog, &[], &names, 10), vec![0x1003]);
        // A cartridge's raw image gets none, as for gaps.
        let (raw, rprog) = analysed(code, Mode::X32, 0x1000, &[0x1000], false);
        assert!(pointer_seeds(&raw, &rprog, &[], &names, 10).is_empty());
    }

    #[test]
    fn a_known_function_range_is_decoded_where_the_analysis_stops() {
        // jmp eax, which the analysis can't follow, then the rest of the function.
        let (img, prog) = analysed(vec![0xFF, 0xE0, 0x31, 0xC0, 0xC3], Mode::X32, 0x1000, &[], true);
        assert!(!instruction_starts(&img, &prog, &[]).contains_key(&0x1002));
        let starts = instruction_starts(&img, &prog, &[(0x1000, 5)]);
        assert!(starts.contains_key(&0x1002) && starts.contains_key(&0x1004), "{starts:?}");
    }

    #[test]
    fn arm_and_thumb_functions_are_each_written_in_their_own_set() {
        // ARM at 0x8000000: ldr r0, [pc, #4]; bx r0. Thumb at 0x8000008: movs r0, #1; b to the
        // ARM function. Then the literal: a pointer to it, and a word with the Thumb bit nothing
        // loads.
        let code = vec![0x04, 0x00, 0x9F, 0xE5, 0x10, 0xFF, 0x2F, 0xE1, 0x01, 0x20, 0xF9, 0xE7, 0x09, 0x00, 0x00, 0x08, 0x0B, 0x00, 0x00, 0x08];
        let (arm, aprog) = analysed(code.clone(), Mode::A32, 0x8000000, &[], false);
        let pointers = loaded_thumb_pointers(&arm, &aprog, 10);
        assert_eq!(pointers, vec![0x8000009]);
        let (thumb, tprog) = analysed(code, Mode::T32, 0x8000000, &pointers, false);
        let s = match split_modes(&[(&arm, &aprog), (&thumb, &tprog)], &Options { original: "o".into(), ..Options::default() }) {
            Ok(s) => s,
            Err(e) => panic!("{e}"),
        };
        let file = |at: &str| s.files.iter().find(|(n, _)| n.contains(at)).map(|(_, t)| t.clone()).unwrap_or_default();
        let (a, t) = (file("08000000"), file("08000008"));
        assert!(a.contains(".arm") && a.contains("bx r0") && !a.contains(".thumb"), "{a}");
        // The branch to another piece can't name its target by number: bytes.
        assert!(t.contains(".thumb") && t.contains("movs") && t.contains(".byte 0xf9, 0xe7"), "{t}");
    }

    #[test]
    fn a_mips_call_to_its_own_start_is_an_address_field() {
        // f: addiu sp,-8; jal f; nop; jr ra; addiu sp,8 (big-endian, at 0x80000000)
        let words: [u32; 5] = [0x27BD_FFF8, 0x0C00_0000, 0, 0x03E0_0008, 0x27BD_0008];
        let mut code: Vec<u8> = words.iter().flat_map(|w| w.to_be_bytes()).collect();
        code.extend([0u8; 64]);
        let img = Image::raw_as(Arc::from(code), Mode::Mips32, 0x8000_0000);
        let prog = match Program::analyze(&img, &Limits::default(), &craft_anything_disasm::NoControl) {
            Ok(p) => p,
            Err(e) => panic!("{e}"),
        };
        let opts = Options { original: "o".into(), portable: Some(Portable { facts: crate::reasm_portable::Facts::default(), pad: 16 }), ..Options::default() };
        let s = match split(&img, &prog, &opts) {
            Ok(s) => s,
            Err(e) => panic!("{e}"),
        };
        // Moving f changes the jal's bytes, so they are an address field.
        assert_eq!(s.address_fields.get(&0x8000_0004), Some(&4));
        // The branch-free instructions around it are not.
        assert!(!s.address_fields.contains_key(&0x8000_0000));
    }

    #[test]
    fn a_portable_split_names_addresses_and_labels_them_once() {
        let (img, prog) = image();
        // A label wanted inside the data after g, and a proven pointer to f in that data.
        let mut facts = crate::reasm_portable::Facts::default();
        facts.names.insert(0x1020);
        facts.sites.insert(0x1030, 4);
        let mut code = img.data.to_vec();
        code[0x30..0x34].copy_from_slice(&0x1000u32.to_le_bytes());
        let img = Image::raw_as(Arc::from(code), Mode::X32, 0x1000);
        let opts = Options { original: "o".into(), portable: Some(Portable { facts, pad: 16 }), ..Options::default() };
        let s = match split(&img, &prog, &opts) {
            Ok(s) => s,
            Err(e) => panic!("{e}"),
        };
        let all: String = s.files.iter().map(|(_, t)| t.as_str()).collect();
        // The call to g, in another file, names g's label; g's file defines it.
        assert!(all.contains("call L_100c") && all.contains("L_100c:"), "{all}");
        assert_eq!(all.matches("L_1020:").count(), 1, "{all}");
        assert!(all.contains(".long L_1000"), "{all}");
        assert_eq!(s.address_fields.get(&0x1030), Some(&4));
    }

    #[test]
    fn a_proven_address_across_decoded_instructions_is_written_as_one() {
        // f: ret. g, a known start, is data read as code (a debug build's description of a stack
        // frame): push es; add [eax],al; add [eax],al; adc [eax],al; add [eax],al; ret. A
        // relocation names 0x1005..0x1009 (the address of f), which the second add and the adc
        // split between them.
        let mut code = vec![0xC3, 0x06, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0xC3];
        code.extend([0xAA; 64]);
        let (img, prog) = analysed(code, Mode::X32, 0x1000, &[0x1000, 0x1001], true);
        let mut facts = crate::reasm_portable::Facts::default();
        facts.sites.insert(0x1005, 4);
        let opts = Options { original: "o".into(), portable: Some(Portable { facts, pad: 16 }), ..Options::default() };
        let s = match split(&img, &prog, &opts) {
            Ok(s) => s,
            Err(e) => panic!("{e}"),
        };
        let all: String = s.files.iter().map(|(_, t)| t.as_str()).collect();
        // Moved, the field must follow f: a name, not the number in its bytes.
        assert!(all.contains(".long L_1000"), "{all}");
        assert_eq!(s.address_fields.get(&0x1005), Some(&4));
    }

    #[test]
    fn bytes_no_segment_loads_take_no_address_fields() {
        // The first 0x100 bytes load at 0x100; the rest load nowhere. A proven pointer site at
        // address 0x180 has the same number as the unloaded byte at file offset 0x180.
        let mut code = vec![0x31, 0xC0, 0xC3];
        code.resize(0x300, 0xAA);
        let mut img = Image::raw_as(Arc::from(code), Mode::X32, 0x100);
        for s in &mut img.bin.sections {
            s.file_size = s.file_size.min(0x100);
        }
        let prog = match Program::analyze(&img, &Limits::default(), &craft_anything_disasm::NoControl) {
            Ok(p) => p,
            Err(e) => panic!("{e}"),
        };
        let mut facts = crate::reasm_portable::Facts::default();
        facts.sites.insert(0x180, 4);
        let opts = Options { original: "o".into(), portable: Some(Portable { facts, pad: 16 }), ..Options::default() };
        let s = match split(&img, &prog, &opts) {
            Ok(s) => s,
            Err(e) => panic!("{e}"),
        };
        assert!(s.data_fields.is_empty(), "{:?}", s.data_fields);
    }

    #[test]
    fn a_call_in_bytes_no_instruction_covers_follows_the_function_it_reaches() {
        // f: ret. g: ret, then a call to f the analysis never reached (code only a pointer it
        // can't see leads to), then padding up to h: ret. Copied as bytes, the call kept its old
        // distance when the code moved and ran into the filled old place.
        let mut code = vec![0xC3, 0xC3, 0xE8, 0xF9, 0xFF, 0xFF, 0xFF];
        code.resize(0x10, 0xCC);
        code.push(0xC3);
        let (img, prog) = analysed(code, Mode::X32, 0x1000, &[0x1000, 0x1001, 0x1010], true);
        let opts = Options { original: "o".into(), portable: Some(Portable { facts: crate::reasm_portable::Facts::default(), pad: 16 }), ..Options::default() };
        let s = match split(&img, &prog, &opts) {
            Ok(s) => s,
            Err(e) => panic!("{e}"),
        };
        let all: String = s.files.iter().map(|(_, t)| t.as_str()).collect();
        assert!(all.contains("L_1000 - . - 4"), "{all}");
        assert_eq!(s.address_fields.get(&0x1003), Some(&4));
    }

    /// Text decoded as code: a short branch to where no code is (Tomb Raider II's `data16 jb`,
    /// its target cut to 16 bits) keeps its bytes, not a symbol its byte can't reach.
    #[test]
    fn a_short_branch_to_no_code_stays_bytes() {
        let mut code = vec![0x66, 0x72, 0x7F, 0xC3];
        code.resize(0x10, 0xCC);
        code.push(0xC3);
        let (img, prog) = analysed(code, Mode::X32, 0x401000, &[0x401000, 0x401010], true);
        let opts = Options { original: "o".into(), portable: Some(Portable { facts: crate::reasm_portable::Facts::default(), pad: 16 }), ..Options::default() };
        let s = match split(&img, &prog, &opts) {
            Ok(s) => s,
            Err(e) => panic!("{e}"),
        };
        let all: String = s.files.iter().map(|(_, t)| t.as_str()).collect();
        assert!(!all.contains("- . - 1"), "{all}");
        assert!(!s.address_fields.contains_key(&0x401002), "{:?}", s.address_fields);
    }

    #[test]
    fn the_moved_build_pads_only_where_a_function_cant_run_on() {
        // f: xor eax, eax, then on into g: xor eax, eax; ret; nop (padding). h: ret. All are
        // known starts; padding goes after g and h only.
        let (img, prog) = analysed(vec![0x31, 0xC0, 0x31, 0xC0, 0xC3, 0x90, 0xC3], Mode::X32, 0x1000, &[0x1000, 0x1002, 0x1006], true);
        let mut facts = crate::reasm_portable::Facts { moved_at: Some((0x2000, 0x10)), moving: vec![(0x1000, 0x1007)], ..Default::default() };
        facts.moved_align = 1;
        let opts = Options { original: "o".into(), portable: Some(Portable { facts, pad: 16 }), ..Options::default() };
        let s = match split(&img, &prog, &opts) {
            Ok(s) => s,
            Err(e) => panic!("{e}"),
        };
        assert_eq!(s.functions.len(), 3);
        let script = s.moved_script.unwrap_or_default();
        assert_eq!(script.matches(". += 0x10;").count(), 2, "{script}");
    }

    /// A table read as code ends where a function surely starts.
    #[test]
    fn nothing_runs_across_a_start_that_is_sure() {
        // A table's last byte with the next function's first two: mov eax, imm32. Then ret.
        let (img, prog) = analysed(vec![0xB8, 0x31, 0xC0, 0x40, 0x90, 0xC3], Mode::X32, 0x1000, &[0x1000, 0x1001], true);
        let entries = |sure: &[u64]| -> Vec<u64> {
            let opts = Options { original: "o".into(), sure: sure.iter().copied().collect(), ..Options::default() };
            split(&img, &prog, &opts).unwrap_or_else(|e| panic!("{e}")).functions.iter().map(|f| f.entry).collect()
        };
        assert!(!entries(&[]).contains(&0x1001));
        assert!(entries(&[0x1001]).contains(&0x1001));
    }

    /// `loope` has no longer form, so nothing goes between it and where it leads.
    #[test]
    fn a_loop_into_another_function_is_kept_in_reach() {
        // f: ret. g: ret. h: loope f; ret.
        let (img, prog) = analysed(vec![0xC3, 0xC3, 0xE1, 0xFC, 0xC3], Mode::X32, 0x1000, &[0x1000, 0x1001, 0x1002], true);
        let facts = crate::reasm_portable::Facts { moved_at: Some((0x2000, 0x10)), moving: vec![(0x1000, 0x1005)], moved_align: 1, ..Default::default() };
        let opts = Options { original: "o".into(), portable: Some(Portable { facts, pad: 16 }), ..Options::default() };
        let s = split(&img, &prog, &opts).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(s.unpadded, 2, "{:?}", s.ties);
    }

    /// A function whose last instruction isn't a way out runs on into the next: one that ends in
    /// a return, a jump, padding, or a call to a function that never returns doesn't. Where a jump
    /// has a delay slot, the instruction in it isn't the end.
    #[test]
    fn a_function_that_runs_on_into_the_next_is_told() {
        // f: xor eax,eax. g: xor eax,eax; ret. h: call i. i: jmp i. j: call g. k: ret; int3.
        let code = vec![0x31, 0xC0, 0x31, 0xC0, 0xC3, 0xE8, 0, 0, 0, 0, 0xEB, 0xFE, 0xE8, 0xF1, 0xFF, 0xFF, 0xFF, 0xC3, 0xCC, 0xC3];
        let starts = [0x1000, 0x1002, 0x1005, 0x100A, 0x100C, 0x1011, 0x1013];
        let (img, prog) = analysed(code, Mode::X32, 0x1000, &starts, true);
        let s = split(&img, &prog, &Options { original: "o".into(), ..Options::default() }).unwrap_or_else(|e| panic!("{e}"));
        let on: Vec<(u64, u64)> = s.functions.iter().filter_map(|f| Some((f.entry, f.runs_into?))).collect();
        assert_eq!(on, [(0x1000, 0x1002), (0x100C, 0x1011)]);
        assert!(s.notes.iter().any(|n| n.contains("2 functions run on")), "{:?}", s.notes);
        // MIPS: jr ra; addiu sp,sp,8 (its delay slot) ends; beq, then its slot, doesn't.
        let ends = |words: &[u32]| {
            let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_be_bytes()).collect();
            let insns: Vec<(u64, u8)> = (0..words.len() as u64).map(|i| (i * 4, 4)).collect();
            runs_on(Mode::Mips32, &insns, bytes.len() as u64, &|a, l| bytes.get(a as usize..a as usize + l), &|_| None)
        };
        let (jr_ra, addiu, beq, nop) = (0x03E0_0008, 0x27BD_0008, 0x1085_0004, 0);
        assert!(!ends(&[jr_ra, addiu]) && !ends(&[jr_ra, nop, nop]));
        assert!(ends(&[beq, addiu]) && ends(&[addiu, addiu]) && ends(&[beq, nop]));
        let jal = 0x0C00_0000;
        assert!(!ends(&[jal, nop]), "a call nothing is known of isn't said to come back");
    }

    #[test]
    fn names_are_safe_for_an_assembler() {
        assert_eq!(symbol_name("operator new[]", 0x10), "operator_new__");
        assert_eq!(symbol_name("1abc", 0x10), "f_10");
        assert_eq!(symbol_name("i_401000", 0x10), "f_10");
        assert_eq!(symbol_name("", 0x10), "f_10");
    }
}

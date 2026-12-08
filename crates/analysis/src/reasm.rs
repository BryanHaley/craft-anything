//! Partial re-assembly (instruction matching): a program taken apart into one GNU assembler file
//! per function, its other bytes copied from the original by `.incbin`, and a linker script that
//! puts every piece back at its address and file offset, so assembling and linking the files gives
//! the original back, byte for byte.
//!
//! This module only writes text; running the assembler and checking the result is the caller's.
//! Instructions the caller found not to assemble back to their bytes are written as bytes
//! ([`Options::as_bytes`]); with [`Options::labels`] every instruction gets a symbol, so a build
//! shows where each landed and which ones changed.

use craft_anything_disasm::gas::{self, Use};
use craft_anything_disasm::{Image, Mode, Program};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

/// The most files one split writes (functions and pieces), so a hostile program can't make
/// millions of files.
pub const MAX_PIECES: usize = 200_000;
/// A gap inside code at least this long is copied with `.incbin` rather than written as bytes.
const INCBIN_GAP: u64 = 256;
/// Most bytes written per `.byte` line.
const BYTES_PER_LINE: usize = 16;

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
    /// The original as the assembly files name it for `.incbin` (relative to where the assembler
    /// runs).
    pub original: String,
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
}

/// A name an assembler and linker accept, from a function's name.
pub fn symbol_name(name: &str, entry: u64) -> String {
    let clean: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' }).take(60).collect();
    let starts_ok = clean.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_');
    if clean.is_empty() || !starts_ok || clean.starts_with("i_") || clean.starts_with("L_") { format!("f_{entry:x}") } else { clean }
}

/// The instruction starts the analysis found, by address with their lengths: every block of every
/// function decoded from its start to its end. Where two overlap, the first wins.
pub fn instruction_starts(img: &Image, prog: &Program, extents: &[(u64, u64)]) -> BTreeMap<u64, u8> {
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
            if starts.range(at..at + u64::from(insn.len)).next().is_some_and(|(&a, _)| a != at) {
                break;
            }
            starts.entry(at).or_insert(insn.len);
            at += u64::from(insn.len);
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

/// The address a copied piece at file offset `off` runs at: its section's, else the offset.
fn copied_vma(mapped: &[(u64, u64, u64)], off: u64) -> u64 {
    mapped.iter().find(|&&(o, _, l)| off >= o && off - o < l).map_or(off, |&(o, a, _)| a + (off - o))
}

/// A function to write: its entry, the analysis that found it, and its name.
type Found = (u64, usize, String);

/// One analysis of the file in one instruction set, and where its instructions start.
#[derive(Clone, Copy)]
struct Part<'a> {
    img: &'a Image,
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

struct Writer<'a> {
    parts: Vec<Part<'a>>,
    opts: &'a Options,
    split: Split,
}

impl Writer<'_> {
    fn bytes_lines(&self, out: &mut String, lines: &mut usize, addr: u64, bytes: &[u8]) {
        for (i, chunk) in bytes.chunks(BYTES_PER_LINE).enumerate() {
            let _ = writeln!(out, "/* {:x} */{}", addr + (i * BYTES_PER_LINE) as u64, gas::bytes_line(chunk));
            *lines += 1;
        }
    }

    /// One code piece's file: instructions where the analysis found them, bytes elsewhere.
    fn code_file(&mut self, part: usize, file: &str, section: &str, symbol: Option<&str>, span: Span) -> (u32, u32, u64) {
        let Some(&Part { img, mode, starts }) = self.parts.get(part).or(self.parts.first()) else { return (0, 0, 0) };
        let Span { vma, lma, len } = span;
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
            let _ = writeln!(out, "\t.globl {s}\n{s}:");
            lines += 2;
        }
        let end = vma + len;
        // Branch targets inside this piece get a local label.
        let insns: Vec<(u64, u8)> = starts.range(vma..end).map(|(&a, &l)| (a, l)).filter(|&(a, l)| a + u64::from(l) <= end).collect();
        let inside: BTreeSet<u64> = insns.iter().map(|&(a, _)| a).collect();
        let mut targets: BTreeSet<u64> = BTreeSet::new();
        let mut texts: Vec<(u64, u8, Option<String>)> = Vec::with_capacity(insns.len());
        for &(a, l) in &insns {
            let bytes = img.read(a, usize::from(l)).unwrap_or(&[]);
            // An ARM or Thumb branch (not a call) to another piece names its target by number,
            // which an assembler measures from its own section: bytes until targets are symbols.
            let far_branch = matches!(mode, Mode::A32 | Mode::T32)
                && craft_anything_disasm::decode(mode, bytes, a, false).is_some_and(|i| {
                    matches!(i.flow, craft_anything_disasm::Flow::Jump { target } | craft_anything_disasm::Flow::Cond { target } if !inside.contains(&target))
                });
            let text = if self.opts.as_bytes.contains(&a) || bytes.len() != usize::from(l) || far_branch {
                None
            } else {
                gas::line(mode, bytes, a, &|t, u| (u == Use::Branch && inside.contains(&t)).then(|| format!(".L_{t:x}")))
                    .filter(|line| line.len == usize::from(l))
                    .map(|line| line.text)
            };
            if text.is_some()
                && let Some(insn) = craft_anything_disasm::decode(mode, bytes, a, false)
                && let craft_anything_disasm::Flow::Jump { target }
                | craft_anything_disasm::Flow::Cond { target }
                | craft_anything_disasm::Flow::Call { target } = insn.flow
                && inside.contains(&target)
            {
                targets.insert(target);
            }
            texts.push((a, l, text));
        }
        let (mut written, mut as_bytes, mut data_bytes) = (0u32, 0u32, 0u64);
        let mut at = vma;
        for (a, l, text) in texts {
            if a > at {
                data_bytes += self.gap(img, &mut out, &mut lines, at, a - at, lma + (at - vma));
            }
            if targets.contains(&a) {
                let _ = writeln!(out, ".L_{a:x}:");
                lines += 1;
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
                    let _ = writeln!(out, "/* {a:x} */{} /* {said} */", gas::bytes_line(&bytes));
                    lines += 1;
                    as_bytes += 1;
                }
            }
            self.split.insns.insert(a, l);
            at = a + u64::from(l);
        }
        if end > at {
            data_bytes += self.gap(img, &mut out, &mut lines, at, end - at, lma + (at - vma));
        }
        self.split.files.push((file.to_string(), out));
        (written, as_bytes, data_bytes)
    }

    /// Bytes inside code that aren't instructions: written out, or copied when long.
    fn gap(&self, img: &Image, out: &mut String, lines: &mut usize, vma: u64, len: u64, lma: u64) -> u64 {
        if len >= INCBIN_GAP {
            let _ = writeln!(out, "/* {vma:x} */\t.incbin \"{}\", {lma:#x}, {len:#x}", self.opts.original);
            *lines += 1;
        } else {
            let start = usize::try_from(lma).unwrap_or(usize::MAX);
            let end = start.saturating_add(usize::try_from(len).unwrap_or(0)).min(img.data.len());
            let bytes = img.data.get(start..end).unwrap_or(&[]).to_vec();
            self.bytes_lines(out, lines, vma, &bytes);
        }
        len
    }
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
    let all_starts: Vec<BTreeMap<u64, u8>> = analyses.iter().map(|(i, p)| instruction_starts(i, p, &opts.extents)).collect();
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
    let mut w = Writer {
        parts: analyses.iter().zip(&modes).zip(&all_starts).map(|(((i, _), &m), s)| Part { img: i, mode: m, starts: s }).collect(),
        opts,
        split: Split {
            mode,
            files: Vec::new(),
            link_script: String::new(),
            pieces: Vec::new(),
            sections: Vec::new(),
            functions: Vec::new(),
            lines: BTreeMap::new(),
            insns: BTreeMap::new(),
            file_len,
            notes: Vec::new(),
        },
    };
    let mut used: BTreeSet<String> = BTreeSet::new();
    let mut copied: Vec<(u64, u64)> = Vec::new();
    let mut at = 0u64;
    let mut pieces: Vec<Piece> = Vec::new();
    for (ci, &(off, addr, len)) in code.iter().enumerate() {
        if off > at {
            copied.push((at, off - at));
        }
        let out_index = ci;
        let entries: Vec<(u64, usize, String)> = found.range(addr..addr + len).map(|(&e, (k, n))| (e, *k, n.clone())).collect();
        let folder = format!("asm/{}", section_folder(img, addr, ci));
        let mut cursor = addr;
        let mut bounds: Vec<(u64, Option<Found>)> = Vec::new();
        if entries.first().is_none_or(|(e, _, _)| *e > addr) {
            bounds.push((addr, None));
        }
        for (e, k, n) in &entries {
            bounds.push((*e, Some((*e, *k, n.clone()))));
        }
        for (i, (start, func)) in bounds.iter().enumerate() {
            let next = bounds.get(i + 1).map_or(addr + len, |b| b.0);
            if pieces.len() >= MAX_PIECES {
                return Err(format!("the program has more than {MAX_PIECES} pieces to write"));
            }
            let piece_lma = off + (start - addr);
            let section = format!(".p_{piece_lma:x}");
            match func {
                Some((entry, part, name)) => {
                    let mut sym = symbol_name(name, *entry);
                    if !used.insert(sym.clone()) {
                        sym = format!("{sym}_{entry:x}");
                        used.insert(sym.clone());
                    }
                    let file = format!("{folder}/{entry:08x}_{}.s", sym.chars().take(40).collect::<String>());
                    let (insns, as_bytes, data_bytes) =
                        w.code_file(*part, &file, &section, Some(&sym), Span { vma: *start, lma: piece_lma, len: next - start });
                    w.split.functions.push(SplitFunction {
                        name: sym,
                        entry: *entry,
                        file_offset: piece_lma,
                        end: next,
                        file: file.clone(),
                        insns,
                        as_bytes,
                        data_bytes,
                    });
                    pieces.push(Piece {
                        lma: piece_lma,
                        vma: *start,
                        len: next - start,
                        kind: PieceKind::Function { entry: *entry },
                        file,
                        section,
                        out: out_index,
                    });
                }
                None => {
                    let file = format!("{folder}/head_{start:08x}.s");
                    w.code_file(0, &file, &section, None, Span { vma: *start, lma: piece_lma, len: next - start });
                    pieces.push(Piece { lma: piece_lma, vma: *start, len: next - start, kind: PieceKind::Head, file, section, out: out_index });
                }
            }
            cursor = next;
        }
        let _ = cursor;
        at = off + len;
    }
    if at < file_len {
        copied.push((at, file_len - at));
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
            let _ = writeln!(data, "\t.section {section},\"a\"\n\t.incbin \"{}\", {s:#x}, {:#x}", opts.original, e - s);
            copied_pieces.push(Piece { lma: s, vma: copied_vma(&mapped, s), len: e - s, kind: PieceKind::Copied, file: "asm/data.s".into(), section, out: 0 });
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
    let mut script = String::from("/* Puts every piece back at its address (VMA) and file offset (AT) */\nSECTIONS\n{\n");
    for (i, s) in sections.iter().enumerate() {
        let _ = writeln!(script, "  {} {:#x} : AT({:#x}) {{", s.name, s.vma, s.lma);
        for p in pieces.iter().filter(|p| p.out == i) {
            let _ = writeln!(script, "    *({})", p.section);
        }
        script.push_str("  }\n");
    }
    script.push_str(
        "  /DISCARD/ : { *(.comment) *(.note*) *(.ARM.attributes) *(.MIPS.abiflags) *(.reginfo) *(.pdr) *(.gnu.attributes) *(.mdebug*) *(.llvm_addrsig) }\n}\n",
    );
    w.split.link_script = script;
    w.split.pieces = pieces;
    w.split.sections = sections;
    if found.is_empty() {
        w.split.notes.push("No functions were found, so every byte is copied as it is".into());
    }
    Ok(w.split)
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
        let s = match split(&img, &prog, &Options { as_bytes: BTreeSet::from([0x1001]), labels: true, original: "o".into(), extents: Vec::new() }) {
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
    fn names_are_safe_for_an_assembler() {
        assert_eq!(symbol_name("operator new[]", 0x10), "operator_new__");
        assert_eq!(symbol_name("1abc", 0x10), "f_10");
        assert_eq!(symbol_name("i_401000", 0x10), "f_10");
        assert_eq!(symbol_name("", 0x10), "f_10");
    }
}

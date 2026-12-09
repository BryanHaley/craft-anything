//! Constants the build copies from the original, checked against it (lint rule `cited-constant`).
//!
//! A builder that cites where a value comes from (`// $408006FE`, a doc comment naming a routine
//! `INITVIA $408006F2` above the function that does its writes, a table citing its address) can
//! be held to it: each number in that code is looked for among the operands of the cited
//! instruction or routine, or a table among the original's bytes there. Only near misses are
//! findings, the signature of a careless copy (the xv6 rebuild had three constants a digit off):
//! a value the original doesn't have at all (the build's own base address, a mask of its own) is
//! left alone.
//!
//! - A line citing its own instruction (`write(VIA1 + 0x0600, 0x3E); // $408006FE`): one hex
//!   digit off, two adjacent digits swapped, or one bit off (values from 0x10 up).
//! - A table under a comment citing its address, four or more bytes, words or longs, that mostly
//!   matches the original's bytes there but not entirely.
//!
//! Code under a routine's citation isn't held to the routine's values: on the System 6 rebuild
//! every such near miss was right (neighbouring low-memory globals, `$114` beside `$118`; a value
//! two instructions build), so only a citation of one instruction or a table counts.
//!
//! `NOLINT(cited-constant)` on a line, with the reason, excepts it. Only the session's open
//! originals are read, and only outside Clean room.

use crate::lint::Finding;
use craft_anything_disasm::{Image, Op, decode};
use std::path::Path;
use std::sync::Arc;

pub const RULE: &str = "cited-constant";
/// The most source files and bytes read.
const MAX_FILES: usize = 4_000;
const MAX_BYTES: u64 = 2 << 20;
/// Source files, by extension; assembly reads `|` and `;` as comments.
const SOURCE: &[&str] = &["rs", "c", "h", "cc", "cpp", "hpp", "py", "zig", "go", "s", "asm", "inc"];
const ASM: &[&str] = &["s", "asm", "inc"];
const SKIP: &[&str] = &["target", "node_modules", "dist", "build", "out", "obj", "bin", ".git", "vendor"];
/// How far a comment's citation reaches into the code after it.
const ITEM_LINES: usize = 120;
/// A cited table has at least this many entries.
const MIN_TABLE: usize = 4;
/// Smallest value checked: below it, a near value by chance is too likely.
const MIN_VALUE: u64 = 0x10;

/// The original's images to check against: every open native target of the session, none in
/// Clean room.
pub fn originals(session: &crate::session::Session) -> Vec<Arc<Image>> {
    use crate::tools::native_common::{NativeImage, NativeState, image_for};
    if session.clean_room() {
        return Vec::new();
    }
    session
        .targets()
        .filter_map(|t| {
            if let Some(s) = t.ext.get::<NativeState>() {
                return Some(s.img.clone());
            }
            if let Some(i) = t.ext.get::<NativeImage>() {
                return Some(i.0.clone());
            }
            image_for(&t.target).ok().map(Arc::new)
        })
        .filter(|i| i.mode.is_some())
        .collect()
}

/// A number written in the code: its value and how it was written.
#[derive(Debug, Clone, PartialEq)]
struct Literal {
    value: u64,
    text: String,
    hex: bool,
}

/// What a scan found: the near misses, and how many citations named no open original.
#[derive(Debug, Default, PartialEq)]
pub struct Scan {
    pub findings: Vec<Finding>,
    pub unresolved: usize,
}

/// Add the near misses of the constants under `app` to a lint report, when there's an original to
/// check them against.
pub fn add_to(report: &mut crate::lint::Report, app: &Path, originals: &[Arc<Image>]) {
    if originals.is_empty() {
        return;
    }
    let scan = check(app, originals);
    report.ran.push("cited constants against the open original".into());
    report.add(scan.findings);
}

/// Check every cited constant under `app` against `originals`.
pub fn check(app: &Path, originals: &[Arc<Image>]) -> Scan {
    let mut files = Vec::new();
    walk(app, 0, &mut files);
    let mut scan = Scan::default();
    for path in files {
        let Ok(text) = std::fs::read_to_string(&path) else { continue };
        let rel = path.strip_prefix(app).unwrap_or(&path).to_string_lossy().replace('\\', "/");
        let asm = path.extension().and_then(|e| e.to_str()).is_some_and(|e| ASM.contains(&e.to_ascii_lowercase().as_str()));
        check_file(&rel, &text, asm, originals, &mut scan);
    }
    scan
}

fn walk(dir: &Path, depth: usize, out: &mut Vec<std::path::PathBuf>) {
    if depth > 12 || out.len() >= MAX_FILES {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    let mut entries: Vec<_> = entries.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let p = e.path();
        let name = e.file_name().to_string_lossy().to_ascii_lowercase();
        if p.is_dir() {
            if !name.starts_with('.') && !SKIP.contains(&name.as_str()) {
                walk(&p, depth + 1, out);
            }
        } else if p.extension().and_then(|x| x.to_str()).is_some_and(|x| SOURCE.contains(&x.to_ascii_lowercase().as_str()))
            && e.metadata().is_ok_and(|m| m.len() <= MAX_BYTES)
        {
            out.push(p);
        }
    }
}

/// A line's code and its comment.
fn split(line: &str, asm: bool) -> (&str, &str) {
    let t = line.trim_start();
    if t.starts_with("//") || t.starts_with("/*") || t.starts_with('*') || (asm && (t.starts_with('|') || t.starts_with(';'))) {
        return ("", t);
    }
    let mut quoted = false;
    let b = line.as_bytes();
    for i in 0..b.len() {
        match b[i] {
            b'"' => quoted = !quoted,
            b'/' if !quoted && b.get(i + 1) == Some(&b'/') => return (&line[..i], &line[i..]),
            b'|' | b';' if !quoted && asm => return (&line[..i], &line[i..]),
            _ => {}
        }
    }
    (line, "")
}

/// Addresses cited in a comment: `$` or `0x` and six to eight hex digits.
fn citations(comment: &str) -> Vec<u64> {
    let b = comment.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let start = if b[i] == b'$' {
            Some(i + 1)
        } else if b[i] == b'0' && matches!(b.get(i + 1), Some(b'x' | b'X')) && (i == 0 || !b[i - 1].is_ascii_alphanumeric()) {
            Some(i + 2)
        } else {
            None
        };
        if let Some(s) = start {
            let mut j = s;
            let mut digits = String::new();
            while j < b.len() && (b[j].is_ascii_hexdigit() || b[j] == b'_') {
                if b[j] != b'_' {
                    digits.push(b[j] as char);
                }
                j += 1;
            }
            if (6..=8).contains(&digits.len())
                && let Ok(v) = u64::from_str_radix(&digits, 16)
            {
                out.push(v);
            }
            i = j.max(i + 1);
        } else {
            i += 1;
        }
    }
    out
}

/// The numbers written in a piece of code: hex, binary and decimal (and `$hex` in assembly),
/// with a type suffix allowed; not digits inside a name.
fn literals(code: &str, asm: bool) -> Vec<Literal> {
    let b = code.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let after_name = i > 0 && (b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_');
        if after_name || !(b[i].is_ascii_digit() || (asm && b[i] == b'$')) {
            i += 1;
            continue;
        }
        let (radix, s) = match (b[i], b.get(i + 1)) {
            (b'$', _) => (16, i + 1),
            (b'0', Some(b'x' | b'X')) => (16, i + 2),
            (b'0', Some(b'b' | b'B')) => (2, i + 2),
            _ => (10, i),
        };
        let mut j = s;
        let mut digits = String::new();
        while j < b.len() && (b[j].is_ascii_hexdigit() || b[j] == b'_') {
            let c = b[j] as char;
            if c != '_' {
                if !c.is_digit(radix) {
                    break;
                }
                digits.push(c);
            }
            j += 1;
        }
        // A float or a name that starts with digits isn't a constant to check.
        let next = b.get(j).copied().unwrap_or(b' ');
        let suffix = next.is_ascii_alphabetic() && !matches!(next, b'u' | b'i' | b'U' | b'L' | b'l');
        if !digits.is_empty()
            && next != b'.'
            && !suffix
            && let Ok(value) = u64::from_str_radix(&digits, radix)
        {
            out.push(Literal { value, text: code[i..j].to_string(), hex: radix == 16 });
        }
        i = j.max(i + 1);
    }
    out
}

/// The values the instruction at `at` holds: immediates, displacements, addresses, with each
/// one's narrower readings (`#-121` as a byte is `$87`).
fn operand_values(img: &Image, at: u64) -> Vec<(u64, String, u64)> {
    let Some(mode) = img.mode else { return Vec::new() };
    let mut out = Vec::new();
    let read = img.read(at, mode.max_insn_len()).or_else(|| img.read(at, 2));
    if let Some(bytes) = read
        && let Some(insn) = decode(mode, bytes, at, true)
    {
        let mut push = |v: i64| {
            let u = v as u64;
            for w in [u, u & 0xFFFF_FFFF, u & 0xFFFF, u & 0xFF] {
                out.push((w, insn.text(), insn.addr));
            }
        };
        for op in &insn.ops {
            match op {
                Op::Imm(v) => push(*v),
                Op::Mem(m) => {
                    push(m.disp);
                    if let Some(x) = m.addr {
                        push(x as i64);
                    }
                }
                Op::Addr(x) => push(*x as i64),
                _ => {}
            }
        }
        for r in &insn.refs {
            push(*r as i64);
        }
    }
    out
}

fn hex_digits(v: u64) -> String {
    format!("{v:x}")
}

/// One hex digit different, or two adjacent ones swapped, with as many digits.
fn digit_slip(a: u64, b: u64) -> bool {
    let (x, y) = (hex_digits(a), hex_digits(b));
    if x.len() != y.len() || a == b {
        return false;
    }
    let diff: Vec<usize> = x.bytes().zip(y.bytes()).enumerate().filter(|(_, (p, q))| p != q).map(|(i, _)| i).collect();
    diff.len() == 1
        || (diff.len() == 2 && diff[1] == diff[0] + 1 && x.as_bytes()[diff[0]] == y.as_bytes()[diff[1]] && x.as_bytes()[diff[1]] == y.as_bytes()[diff[0]])
}

/// The near miss of `l` among the instruction's values, if `l` isn't one of them.
fn near_miss<'a>(l: &Literal, pool: &'a [(u64, String, u64)]) -> Option<&'a (u64, String, u64)> {
    if l.value < MIN_VALUE || pool.iter().any(|(v, ..)| *v == l.value) {
        return None;
    }
    pool.iter().find(|(v, ..)| *v >= MIN_VALUE && (digit_slip(l.value, *v) || (l.value ^ v).count_ones() == 1))
}

fn show(v: u64, hex: bool) -> String {
    if hex { format!("0x{v:X}") } else { v.to_string() }
}

/// A cited table that mostly matches the original's bytes there but not entirely: the first entry
/// that differs, as (index, written, original).
fn table_slip(img: &Image, at: u64, entries: &[Literal]) -> Option<(usize, u64, u64)> {
    let widest = entries.iter().map(|l| l.value).max().unwrap_or(0);
    let width = if widest <= 0xFF {
        1
    } else if widest <= 0xFFFF {
        2
    } else if widest <= 0xFFFF_FFFF {
        4
    } else {
        return None;
    };
    let bytes = img.read(at, entries.len() * width)?;
    let big = img.bin.arch.big_endian();
    let original: Vec<u64> = bytes
        .chunks(width)
        .map(|c| {
            let mut v = 0u64;
            for k in 0..width {
                let byte = u64::from(c[if big { k } else { width - 1 - k }]);
                v = (v << 8) | byte;
            }
            v
        })
        .collect();
    let same = entries.iter().zip(&original).filter(|(l, o)| l.value == **o).count();
    // Mostly the original's (three in four) but not all: a copy with a slip in it.
    (same < entries.len() && same * 4 >= entries.len() * 3)
        .then(|| entries.iter().zip(&original).enumerate().find(|(_, (l, o))| l.value != **o).map(|(i, (l, o))| (i, l.value, *o)))
        .flatten()
}

/// The code a comment-only citation reaches (a table's): from line `start`, to the end of the item it opens
/// (its braces or brackets closed, or a `;` at the top level), at most [`ITEM_LINES`].
fn item_end(lines: &[(&str, &str)], start: usize) -> usize {
    let mut depth: i64 = 0;
    let mut opened = false;
    for (k, (code, _)) in lines.iter().enumerate().skip(start).take(ITEM_LINES) {
        for c in code.chars() {
            match c {
                '{' | '[' | '(' => {
                    depth += 1;
                    opened = true;
                }
                '}' | ']' | ')' => depth -= 1,
                ';' if depth <= 0 => return k,
                _ => {}
            }
        }
        if opened && depth <= 0 {
            return k;
        }
    }
    (start + ITEM_LINES).min(lines.len()).saturating_sub(1)
}

fn check_file(rel: &str, text: &str, asm: bool, originals: &[Arc<Image>], scan: &mut Scan) {
    let raw: Vec<&str> = text.lines().collect();
    let lines: Vec<(&str, &str)> = raw.iter().map(|l| split(l, asm)).collect();
    let image_for = |a: u64| originals.iter().find(|i| i.read(a, 1).is_some());
    let excepted = |k: usize| raw[k].contains("NOLINT(cited-constant)");
    let mut pending: Vec<u64> = Vec::new();
    let mut k = 0;
    while k < lines.len() {
        let (code, comment) = lines[k];
        let cited = citations(comment);
        if code.trim().is_empty() {
            // A comment line gathers citations for the code after it; a blank line drops them.
            if raw[k].trim().is_empty() {
                pending.clear();
            } else {
                pending.extend(cited);
            }
            k += 1;
            continue;
        }
        // This line's own citations: its numbers against that one instruction.
        for &a in &cited {
            match image_for(a) {
                Some(img) => {
                    let pool = operand_values(img, a);
                    for l in literals(code, asm) {
                        if let Some((v, insn, at)) = near_miss(&l, &pool).filter(|_| !excepted(k)) {
                            scan.findings.push(slip(rel, k, &l, *v, insn, *at));
                        }
                    }
                }
                None => scan.unresolved += 1,
            }
        }
        // Citations in the comments above: the item they open.
        if !pending.is_empty() {
            let end = item_end(&lines, k);
            for &a in &pending {
                let Some(img) = image_for(a) else {
                    scan.unresolved += 1;
                    continue;
                };
                // A table: the numbers after `=` (or all of them), against the original's bytes.
                let body: Vec<(usize, Literal)> = (k..=end)
                    .flat_map(|n| {
                        let c = lines[n].0;
                        let c = if n == k { c.split_once('=').map_or(c, |(_, r)| r) } else { c };
                        literals(c, asm).into_iter().map(move |l| (n, l))
                    })
                    .collect();
                let entries: Vec<Literal> = body.iter().map(|(_, l)| l.clone()).collect();
                if entries.len() >= MIN_TABLE
                    && let Some((i, written, original)) = table_slip(img, a, &entries)
                    && !excepted(body[i].0)
                {
                    let hex = entries[i].hex;
                    scan.findings.push(Finding {
                        file: rel.to_string(),
                        line: u32::try_from(body[i].0 + 1).unwrap_or(u32::MAX),
                        rule: RULE.into(),
                        message: format!(
                            "entry {i} of the table cited at ${a:08X} is {} where the original's is {} (the rest match): copy it from the original, or say why it differs with NOLINT(cited-constant)",
                            show(written, hex),
                            show(original, hex)
                        ),
                    });
                    continue;
                }
            }
            pending.clear();
            k = end + 1;
            continue;
        }
        k += 1;
    }
}

fn slip(rel: &str, k: usize, l: &Literal, v: u64, insn: &str, at: u64) -> Finding {
    Finding {
        file: rel.to_string(),
        line: u32::try_from(k + 1).unwrap_or(u32::MAX),
        rule: RULE.into(),
        message: format!(
            "`{}` is a near miss of {} in the original's `{insn}` at ${at:08X}, which this line cites: copy the value from the original, or say why it differs with NOLINT(cited-constant)",
            l.text,
            show(v, l.hex)
        ),
    }
}

#[cfg(test)]
#[path = "cited_tests.rs"]
mod tests;

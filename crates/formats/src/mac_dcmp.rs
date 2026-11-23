//! Compressed classic Mac OS resources. From System 7 on, the Resource Manager can keep a resource
//! compressed: its data starts with the tag `A8 9F 65 72`, then a header naming the size it
//! expands to and the `dcmp` resource (a decompressor) that expands it. [`decompress`] reads the
//! four System 7 has: `dcmp` 0 and 1 (byte codes, for code and small resources), 2 (a byte for each
//! word, from a table; sounds) and 3 (System 7.5's bit stream, for the Finder's and the System's
//! code). Each format was worked out here from Apple's own decompressor, and the tables they use
//! (`DCMP0_WORDS` and the rest) are those decompressors' constants.
//!
//! `dcmp` 0 and 1 are streams of opcode bytes: runs of literal bytes (some also remembered), copies
//! of a remembered run by its number, constant words or byte pairs, and a few extended operations
//! that rebuild jump tables, fill or step through values. `dcmp` 2 maps each byte to a word, from
//! a table of Apple's or one at the front of the data; a tag byte before every eight words can say
//! which are mapped and which are literal.
//!
//! `dcmp` 3 is a bit stream (most significant bit first) of tokens. Each token is either a run of
//! literal bytes or a copy of earlier output: a length, then a distance back from the end of what
//! has been written so far. Lengths, literal counts and distances each have a variable-length
//! code; which distance code applies depends on how much has been written (a copy can't reach
//! before the start). Bounds-checked throughout: a damaged stream is an error, never a panic.

use crate::FormatError;

/// The tag a compressed resource's data starts with.
pub const TAG: [u8; 4] = [0xa8, 0x9f, 0x65, 0x72];

/// The most a resource may expand to (the Resource Manager keeps resources under 16 MB).
pub const MAX_EXPANDED: usize = 16 << 20;

/// A compressed resource's header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// 9 for the format System 7.5 writes (with a 16-bit decompressor id), 8 for the older one.
    pub version: u8,
    /// How long the header is: where the compressed bytes start.
    pub len: usize,
    /// How many bytes the resource expands to.
    pub expanded: usize,
    /// The `dcmp` resource that expands it, when the header names one we know how to read.
    pub decompressor: Option<i16>,
}

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes([*b.get(at)?, *b.get(at + 1)?, *b.get(at + 2)?, *b.get(at + 3)?]))
}

/// The header of a compressed resource's data, or `None` when it doesn't start with [`TAG`].
pub fn header(data: &[u8]) -> Option<Header> {
    if !data.starts_with(&TAG) {
        return None;
    }
    let len = usize::from(be16(data, 4)?);
    let version = *data.get(6)?;
    let expanded = be32(data, 8)? as usize;
    // Version 9 keeps the decompressor's id at 12; version 8 at 14 (after two bytes of buffer sizes).
    let decompressor = match version {
        9 => be16(data, 12).map(|v| v as i16),
        8 => be16(data, 14).map(|v| v as i16),
        _ => None,
    };
    Some(Header { version, len, expanded, decompressor })
}

/// Expand a compressed resource's data (the whole of it, tag and header included).
pub fn decompress(data: &[u8]) -> Result<Vec<u8>, FormatError> {
    let bad = |why: String| FormatError::Malformed(format!("compressed resource: {why}"));
    let h = header(data).ok_or_else(|| bad("it doesn't start with A89F6572".into()))?;
    if h.expanded > MAX_EXPANDED {
        return Err(bad(format!("it says it expands to {} bytes, more than a resource can hold", h.expanded)));
    }
    let stream = data.get(h.len..).ok_or_else(|| bad("its header runs past the end".into()))?;
    match h.decompressor {
        Some(0) => byte_code(stream, h.expanded, &BYTE_CODE_0),
        Some(1) => byte_code(stream, h.expanded, &BYTE_CODE_1),
        Some(2) => dcmp2(stream, h.expanded, data.get(16).copied().unwrap_or(0), data.get(17).copied().unwrap_or(0)),
        Some(3) => dcmp3(stream, h.expanded),
        Some(n) => return Err(FormatError::Unsupported(format!("a resource compressed with dcmp {n} (dcmp 0 to 3 are read)"))),
        None => return Err(FormatError::Unsupported(format!("a compressed resource with a version {} header (versions 8 and 9 are read)", h.version))),
    }
    .map_err(bad)
}

/// How `dcmp` 0 and 1 lay out their opcodes; the two differ only in this.
struct ByteCode {
    /// Literal runs whose length is in the opcode, `(first opcode, last, length at the first)`,
    /// not remembered then remembered; each opcode after the first adds `step` bytes.
    runs: [(u8, u8, usize); 2],
    step: usize,
    /// The opcode that copies remembered run 0, and the first opcode past the short copies.
    copies: (u8, u8),
    /// Opcodes for a literal run with its length given (not remembered, remembered), and how
    /// many bytes each unit of the length is.
    counted: (u8, u8, usize),
    /// Opcodes for a copy by a one-byte number past the short copies, by one past those plus 256,
    /// and by a two-byte number.
    far: (u8, u8, u8),
    /// The first opcode that writes a constant (a word, or for `dcmp` 1 a byte pair), and the constants.
    constants: (u8, &'static [u16]),
}

const BYTE_CODE_0: ByteCode = ByteCode {
    runs: [(0x01, 0x0f, 2), (0x11, 0x1f, 2)],
    step: 2,
    copies: (0x23, 0x4b),
    counted: (0x00, 0x10, 2),
    far: (0x20, 0x21, 0x22),
    constants: (0x4b, &DCMP0_WORDS),
};

const BYTE_CODE_1: ByteCode = ByteCode {
    runs: [(0x00, 0x0f, 1), (0x10, 0x1f, 1)],
    step: 1,
    copies: (0x20, 0xd0),
    counted: (0xd0, 0xd1, 1),
    far: (0xd2, 0xd3, 0xd4),
    constants: (0xd5, &DCMP1_PAIRS),
};

fn next_byte(s: &[u8], at: &mut usize) -> Result<u8, String> {
    let b = *s.get(*at).ok_or("the data ends inside an operation")?;
    *at += 1;
    Ok(b)
}

/// The number most `dcmp` 0 and 1 operations take: a byte below 0x80 is itself; 0xFF is followed
/// by a 32-bit number; any other is a signed number made of 15 bits, the top ones from the first
/// byte less 0xC0, the low byte the next one.
fn count(s: &[u8], at: &mut usize) -> Result<i32, String> {
    let b = next_byte(s, at)?;
    Ok(match b {
        0..0x80 => i32::from(b),
        0xff => i32::from_be_bytes([next_byte(s, at)?, next_byte(s, at)?, next_byte(s, at)?, next_byte(s, at)?]),
        _ => {
            let hi = (((u16::from(b).wrapping_sub(0xc0) << 8) << 1) as i16 >> 1) as u16;
            i32::from((hi & 0xff00 | u16::from(next_byte(s, at)?)) as i16)
        }
    })
}

/// The output so far, checked against what the header promises (with room for one operation's
/// slack): writing past it is damage.
struct Out {
    bytes: Vec<u8>,
    room: usize,
}

impl Out {
    fn put(&mut self, b: &[u8]) -> Result<(), String> {
        if self.bytes.len().saturating_add(b.len()) > self.room {
            return Err("it expands past the size its header gives".into());
        }
        self.bytes.extend_from_slice(b);
        Ok(())
    }
}

/// `dcmp` 0 or 1.
fn byte_code(s: &[u8], expanded: usize, code: &ByteCode) -> Result<Vec<u8>, String> {
    let mut out = Out { bytes: Vec::with_capacity(expanded), room: expanded.saturating_add(16) };
    // Remembered runs, as ranges of the input.
    let mut runs: Vec<(usize, usize)> = Vec::new();
    let mut at = 0usize;
    let literal = |n: usize, remember: bool, at: &mut usize, runs: &mut Vec<(usize, usize)>, out: &mut Out| -> Result<(), String> {
        let run = s.get(*at..at.saturating_add(n)).ok_or("a literal run past the end of the data")?;
        if remember {
            runs.push((*at, n));
        }
        out.put(run)?;
        *at += n;
        Ok(())
    };
    let copy = |i: usize, runs: &[(usize, usize)], out: &mut Out| -> Result<(), String> {
        let &(from, n) = runs.get(i).ok_or_else(|| format!("a copy of run {i}, with {} remembered", runs.len()))?;
        out.put(s.get(from..from + n).unwrap_or_default())
    };
    let short = usize::from(code.copies.1 - code.copies.0);
    let (far1, far2, far16) = code.far;
    loop {
        let op = *s.get(at).ok_or("the data ends before its end mark")?;
        at += 1;
        match op {
            0xff => break,
            0xfe => extended(s, &mut at, &mut out)?,
            _ if op == code.counted.0 || op == code.counted.1 => {
                let n = (count(s, &mut at)? as usize).wrapping_mul(code.counted.2) & 0xffff;
                literal(n, op == code.counted.1, &mut at, &mut runs, &mut out)?;
            }
            _ if op == far1 => {
                let i = usize::from(next_byte(s, &mut at)?) + short;
                copy(i, &runs, &mut out)?;
            }
            _ if op == far2 => {
                let i = usize::from(next_byte(s, &mut at)?) + short + 0x100;
                copy(i, &runs, &mut out)?;
            }
            _ if op == far16 => {
                let (hi, lo) = (next_byte(s, &mut at)?, next_byte(s, &mut at)?);
                copy((usize::from(hi) << 8 | usize::from(lo)) + short, &runs, &mut out)?;
            }
            _ if (code.copies.0..code.copies.1).contains(&op) => copy(usize::from(op - code.copies.0), &runs, &mut out)?,
            _ => {
                if let Some(remember) = code.runs.iter().position(|&(first, last, _)| (first..=last).contains(&op)) {
                    let (first, _, len) = code.runs[remember];
                    literal(len + usize::from(op - first) * code.step, remember == 1, &mut at, &mut runs, &mut out)?;
                } else {
                    let (first, table) = code.constants;
                    let w = *table.get(usize::from(op.wrapping_sub(first))).ok_or_else(|| format!("opcode {op:#04x}"))?;
                    out.put(&w.to_be_bytes())?;
                }
            }
        }
    }
    out.bytes.truncate(expanded);
    Ok(out.bytes)
}

/// `dcmp` 0 and 1's extended operations (opcode 0xFE, then a sub-operation).
fn extended(s: &[u8], at: &mut usize, out: &mut Out) -> Result<(), String> {
    let word = |out: &mut Out, v: i32| out.put(&(v as u16).to_be_bytes());
    match next_byte(s, at)? {
        // A jump table: `move.w #segment,-(sp)`, `_LoadSeg`, then the next entry's offset.
        0 => {
            let (segment, n) = (count(s, at)?, count(s, at)?);
            let mut offset = 6i32;
            for _ in 0..(n as u16) {
                offset = offset.wrapping_add(count(s, at)?.wrapping_sub(6));
                for v in [0x3f3c, segment, 0xa9f0, offset] {
                    word(out, v)?;
                }
            }
            for v in [0x3f3c, segment, 0xa9f0] {
                word(out, v)?;
            }
        }
        // `bsr.w` / `jmp d16(a5)` pairs: the branch's distance falls by 8 each time; the jump's
        // rises by a step, or each is given when the step is 0.
        1 => {
            let (mut branch, step, n, mut jump) = (count(s, at)?, count(s, at)?, count(s, at)?, count(s, at)?);
            for k in 0..=u32::from(n as u16) {
                if k > 0 {
                    branch = branch.wrapping_sub(8);
                    jump = if step as u16 != 0 { jump.wrapping_add(step) } else { count(s, at)? };
                }
                for v in [0x6100, branch, 0x4eed, jump] {
                    word(out, v)?;
                }
            }
        }
        // A byte (2) or a word (3), n + 1 times.
        sub @ (2 | 3) => {
            let (v, n) = (count(s, at)?, count(s, at)?);
            for _ in 0..=u32::from(n as u16) {
                if sub == 2 { out.put(&[v as u8])? } else { word(out, v)? }
            }
        }
        // A value, then n more, each a step from the last: a signed byte (4) or a number (5) for
        // words, a number for 32-bit values (6).
        sub @ 4..=6 => {
            let (mut v, n) = (count(s, at)?, count(s, at)?);
            let put = |out: &mut Out, v: i32| if sub == 6 { out.put(&v.to_be_bytes()) } else { word(out, v) };
            put(out, v)?;
            for _ in 0..(n as u16) {
                let step = if sub == 4 { i32::from(next_byte(s, at)? as i8) } else { count(s, at)? };
                v = v.wrapping_add(step);
                put(out, v)?;
            }
        }
        // Apple's decompressor does nothing for any other.
        _ => {}
    }
    Ok(())
}

/// `dcmp` 2: each byte stands for a word of a table (Apple's, or `table_size + 1` words at the
/// front of the data when bit 0 of `flags` is set); with bit 1, a tag byte before every eight
/// words says, most significant bit first, which are table bytes (1) and which literal words (0).
/// An odd last byte is copied as it is.
fn dcmp2(s: &[u8], expanded: usize, table_size: u8, flags: u8) -> Result<Vec<u8>, String> {
    let end = || "the data ends early".to_string();
    let mut at = 0usize;
    let own: Vec<u16>;
    let table: &[u16] = if flags & 1 != 0 {
        let n = usize::from(table_size) + 1;
        own = s.get(..n * 2).ok_or_else(end)?.as_chunks::<2>().0.iter().map(|c| u16::from_be_bytes(*c)).collect();
        at = n * 2;
        &own
    } else {
        &DCMP2_TABLE
    };
    let mut out = Vec::with_capacity(expanded);
    let words = expanded / 2;
    let mapped = |at: &mut usize, out: &mut Vec<u8>| -> Result<(), String> {
        let b = *s.get(*at).ok_or_else(end)?;
        *at += 1;
        let w = *table.get(usize::from(b)).ok_or_else(|| format!("byte {b:#04x} past a table of {}", table.len()))?;
        out.extend_from_slice(&w.to_be_bytes());
        Ok(())
    };
    if flags & 2 == 0 {
        for _ in 0..words {
            mapped(&mut at, &mut out)?;
        }
    } else {
        let mut done = 0;
        while done < words {
            let tags = *s.get(at).ok_or_else(end)?;
            at += 1;
            for bit in 0..(words - done).min(8) {
                if tags & (0x80 >> bit) != 0 {
                    mapped(&mut at, &mut out)?;
                } else {
                    out.extend_from_slice(s.get(at..at + 2).ok_or_else(end)?);
                    at += 2;
                }
                done += 1;
            }
        }
    }
    if expanded % 2 == 1 {
        out.push(*s.get(at).ok_or_else(end)?);
    }
    Ok(out)
}

/// `dcmp` 0's words for opcodes 0x4B to 0xFD, as its handlers write them.
const DCMP0_WORDS: [u16; 179] = [
    0x0000, 0x4eba, 0x0008, 0x4e75, 0x000c, 0x4ead, 0x2053, 0x2f0b, 0x6100, 0x0010, 0x7000, 0x2f00, 0x486e, 0x2050, 0x206e, 0x2f2e, 0xfffc, 0x48e7, 0x3f3c,
    0x0004, 0xfff8, 0x2f0c, 0x2006, 0x4eed, 0x4e56, 0x2068, 0x4e5e, 0x0001, 0x588f, 0x4fef, 0x0002, 0x0018, 0x6000, 0xffff, 0x508f, 0x4e90, 0x0006, 0x266e,
    0x0014, 0xfff4, 0x4cee, 0x000a, 0x000e, 0x41ee, 0x4cdf, 0x48c0, 0xfff0, 0x2d40, 0x0012, 0x302e, 0x7001, 0x2f28, 0x2054, 0x6700, 0x0020, 0x001c, 0x205f,
    0x1800, 0x266f, 0x4878, 0x0016, 0x41fa, 0x303c, 0x2840, 0x7200, 0x286e, 0x200c, 0x6600, 0x206b, 0x2f07, 0x558f, 0x0028, 0xfffe, 0xffec, 0x22d8, 0x200b,
    0x000f, 0x598f, 0x2f3c, 0xff00, 0x0118, 0x81e1, 0x4a00, 0x4eb0, 0xffe8, 0x48c7, 0x0003, 0x0022, 0x0007, 0x001a, 0x6706, 0x6708, 0x4ef9, 0x0024, 0x2078,
    0x0800, 0x6604, 0x002a, 0x4ed0, 0x3028, 0x265f, 0x6704, 0x0030, 0x43ee, 0x3f00, 0x201f, 0x001e, 0xfff6, 0x202e, 0x42a7, 0x2007, 0xfffa, 0x6002, 0x3d40,
    0x0c40, 0x6606, 0x0026, 0x2d48, 0x2f01, 0x70ff, 0x6004, 0x1880, 0x4a40, 0x0040, 0x002c, 0x2f08, 0x0011, 0xffe4, 0x2140, 0x2640, 0xfff2, 0x426e, 0x4eb9,
    0x3d7c, 0x0038, 0x000d, 0x6006, 0x422e, 0x203c, 0x670c, 0x2d68, 0x6608, 0x4a2e, 0x4aae, 0x002e, 0x4840, 0x225f, 0x2200, 0x670a, 0x3007, 0x4267, 0x0032,
    0x2028, 0x0009, 0x487a, 0x0200, 0x2f2b, 0x0005, 0x226e, 0x6602, 0xe580, 0x670e, 0x660a, 0x0050, 0x3e00, 0x660c, 0x2e00, 0xffee, 0x206d, 0x2040, 0xffe0,
    0x5340, 0x6008, 0x0480, 0x0068, 0x0b7c, 0x4400, 0x41e8, 0x4841,
];

/// `dcmp` 1's byte pairs for opcodes 0xD5 to 0xFD.
const DCMP1_PAIRS: [u16; 41] = [
    0x0000, 0x0001, 0x0002, 0x0003, 0x2e01, 0x3e01, 0x0101, 0x1e01, 0xffff, 0x0e01, 0x3100, 0x1112, 0x0107, 0x3332, 0x1239, 0xed10, 0x0127, 0x2322, 0x0137,
    0x0706, 0x0117, 0x0123, 0x00ff, 0x002f, 0x070e, 0xfd3c, 0x0135, 0x0115, 0x0102, 0x0007, 0x003e, 0x05d5, 0x0201, 0x0607, 0x0708, 0x3001, 0x0133, 0x0010,
    0x1716, 0x373e, 0x3637,
];

/// `dcmp` 2's built-in table: the word each byte stands for when the data brings none.
const DCMP2_TABLE: [u16; 256] = [
    0x0000, 0x0008, 0x4eba, 0x206e, 0x4e75, 0x000c, 0x0004, 0x7000, 0x0010, 0x0002, 0x486e, 0xfffc, 0x6000, 0x0001, 0x48e7, 0x2f2e, 0x4e56, 0x0006, 0x4e5e,
    0x2f00, 0x6100, 0xfff8, 0x2f0b, 0xffff, 0x0014, 0x000a, 0x0018, 0x205f, 0x000e, 0x2050, 0x3f3c, 0xfff4, 0x4cee, 0x302e, 0x6700, 0x4cdf, 0x266e, 0x0012,
    0x001c, 0x4267, 0xfff0, 0x303c, 0x2f0c, 0x0003, 0x4ed0, 0x0020, 0x7001, 0x0016, 0x2d40, 0x48c0, 0x2078, 0x7200, 0x588f, 0x6600, 0x4fef, 0x42a7, 0x6706,
    0xfffa, 0x558f, 0x286e, 0x3f00, 0xfffe, 0x2f3c, 0x6704, 0x598f, 0x206b, 0x0024, 0x201f, 0x41fa, 0x81e1, 0x6604, 0x6708, 0x001a, 0x4eb9, 0x508f, 0x202e,
    0x0007, 0x4eb0, 0xfff2, 0x3d40, 0x001e, 0x2068, 0x6606, 0xfff6, 0x4ef9, 0x0800, 0x0c40, 0x3d7c, 0xffec, 0x0005, 0x203c, 0xffe8, 0xdefc, 0x4a2e, 0x0030,
    0x0028, 0x2f08, 0x200b, 0x6002, 0x426e, 0x2d48, 0x2053, 0x2040, 0x1800, 0x6004, 0x41ee, 0x2f28, 0x2f01, 0x670a, 0x4840, 0x2007, 0x6608, 0x0118, 0x2f07,
    0x3028, 0x3f2e, 0x302b, 0x226e, 0x2f2b, 0x002c, 0x670c, 0x225f, 0x6006, 0x00ff, 0x3007, 0xffee, 0x5340, 0x0040, 0xffe4, 0x4a40, 0x660a, 0x000f, 0x4ead,
    0x70ff, 0x22d8, 0x486b, 0x0022, 0x204b, 0x670e, 0x4aae, 0x4e90, 0xffe0, 0xffc0, 0x002a, 0x2740, 0x6702, 0x51c8, 0x02b6, 0x487a, 0x2278, 0xb06e, 0xffe6,
    0x0009, 0x322e, 0x3e00, 0x4841, 0xffea, 0x43ee, 0x4e71, 0x7400, 0x2f2c, 0x206c, 0x003c, 0x0026, 0x0050, 0x1880, 0x301f, 0x2200, 0x660c, 0xffda, 0x0038,
    0x6602, 0x302c, 0x200c, 0x2d6e, 0x4240, 0xffe2, 0xa9f0, 0xff00, 0x377c, 0xe580, 0xffdc, 0x4868, 0x594f, 0x0034, 0x3e1f, 0x6008, 0x2f06, 0xffde, 0x600a,
    0x7002, 0x0032, 0xffcc, 0x0080, 0x2251, 0x101f, 0x317c, 0xa029, 0xffd8, 0x5240, 0x0100, 0x6710, 0xa023, 0xffce, 0xffd4, 0x2006, 0x4878, 0x002e, 0x504f,
    0x43fa, 0x6712, 0x7600, 0x41e8, 0x4a6e, 0x20d9, 0x005a, 0x7fff, 0x51ca, 0x005c, 0x2e00, 0x0240, 0x48c7, 0x6714, 0x0c80, 0x2e9f, 0xffd6, 0x8000, 0x1000,
    0x4842, 0x4a6b, 0xffd2, 0x0048, 0x4a47, 0x4ed1, 0x206f, 0x0041, 0x600c, 0x2a78, 0x422e, 0x3200, 0x6574, 0x6716, 0x0044, 0x486d, 0x2008, 0x486c, 0x0b7c,
    0x2640, 0x0400, 0x0068, 0x206d, 0x000d, 0x2a40, 0x000b, 0x003e, 0x0220,
];

/// How far a stream may be read past its end: the decompressor reads ahead a little to fill its
/// bit buffer, and those bytes are never used.
const LOOK_AHEAD: usize = 4;

struct Bits<'a> {
    data: &'a [u8],
    at: usize,
    acc: u64,
    avail: u32,
}

impl Bits<'_> {
    /// The next `n` bits (at most 32), most significant first.
    fn read(&mut self, n: u32) -> Result<u32, String> {
        while self.avail < n {
            let byte = match self.data.get(self.at) {
                Some(&b) => b,
                None if self.at < self.data.len() + LOOK_AHEAD => 0,
                None => return Err("the stream ends before its last token".into()),
            };
            self.at += 1;
            self.acc = (self.acc << 8 | u64::from(byte)) & 0xffff_ffff_ffff;
            self.avail += 8;
        }
        self.avail -= n;
        Ok(((self.acc >> self.avail) & ((1u64 << n) - 1)) as u32)
    }

    fn bit(&mut self) -> Result<bool, String> {
        Ok(self.read(1)? == 1)
    }
}

/// A copy's length code: a count of leading 1 bits (at most ten), then a value in a range that
/// count picks.
fn length(b: &mut Bits) -> Result<u32, String> {
    let mut ones = 0;
    while ones < 10 && b.bit()? {
        ones += 1;
    }
    Ok(match ones {
        0 => b.read(1)?,
        1 if !b.bit()? => 2,
        1 => b.read(1)? + 3,
        2 if !b.bit()? => b.read(1)? + 5,
        2 => b.read(2)? + 7,
        3 => b.read(3)? + 0xb,
        4 => b.read(3)? + 0x13,
        k => b.read(k)? + (1 << k) - 5,
    })
}

/// A literal run's length (1 to 63).
fn literals(b: &mut Bits) -> Result<u32, String> {
    if !b.bit()? {
        return Ok(1);
    }
    Ok(match b.read(2)? {
        0 => 2,
        1 => 3,
        2 => b.read(2)? + 4,
        _ => match b.read(4)? {
            s @ 0..8 => s + 8,
            s @ 8..12 => (s - 8) * 4 + 0x10 + b.read(2)?,
            s => (s - 12) * 8 + 0x20 + b.read(3)?,
        },
    })
}

/// The output length up to which each distance code applies; beyond the last, the last code.
const DISTANCE_CODES: [usize; 14] = [0xa, 0x14, 0x28, 0x50, 0xa0, 0x2a0, 0x3e8, 0xa80, 0x1500, 0x2a00, 0x5400, 0xa800, 0x11170, 0x2a000];

/// A copy's distance back from `written` bytes of output. Code `i` has three forms: a 0 bit and
/// `i` bits (distances from 1), `10` and `i + 2` bits (from 2^i + 1), or `11` and as many bits as
/// a copy from this far in can need (from 2^i + 1 + 2^(i+2)), at most `i + 4`.
fn distance(b: &mut Bits, written: usize) -> Result<u32, String> {
    let i = DISTANCE_CODES.iter().position(|&t| written <= t).unwrap_or(DISTANCE_CODES.len()) as u32;
    if !b.bit()? {
        return Ok(if i == 0 { 1 } else { b.read(i)? + 1 });
    }
    if !b.bit()? {
        return Ok(b.read(i + 2)? + (1 << i) + 1);
    }
    let base = (1u32 << i) + 1 + (1 << (i + 2));
    let mut k = 1;
    while k < i + 4 && written as u64 >= u64::from(far_limit(i, k, base)) {
        k += 1;
    }
    Ok(b.read(k)? + base)
}

/// The output length below which code `i`'s far form uses `k` bits: where a distance of `k`
/// bits would first reach back to the start. Apple's decompressor has two thresholds off that
/// rule, kept as they are: code 7 moves to 11 bits from 0x66d, not 0x681, and code 14's 7-bit
/// limit is 0x200d (code 14 only applies past 0x2a000, so it never matters there).
fn far_limit(i: u32, k: u32, base: u32) -> u32 {
    match (i, k) {
        (7, 10) => 0x66d,
        (14, 7) => 0x200d,
        _ => base + (1 << k),
    }
}

fn dcmp3(stream: &[u8], expanded: usize) -> Result<Vec<u8>, String> {
    let mut b = Bits { data: stream, at: 0, acc: 0, avail: 0 };
    let mut out: Vec<u8> = Vec::with_capacity(expanded);
    // A literal run is followed by a copy unless it was the longest a run can be; after a run,
    // copies are one byte longer (a two-byte copy there would be a run of literals).
    let mut literal_next = true;
    while out.len() < expanded {
        let m = length(&mut b)?;
        if m == 0 && literal_next {
            let n = literals(&mut b)?;
            literal_next = n > 0x3e;
            for _ in 0..n {
                out.push(b.read(8)? as u8);
            }
            continue;
        }
        let len = m + 2 + u32::from(!literal_next);
        literal_next = true;
        let d = distance(&mut b, out.len())? as usize;
        let from = out.len().checked_sub(d).filter(|_| d > 0).ok_or_else(|| format!("a copy from {d} bytes back, with {} written", out.len()))?;
        for j in 0..len as usize {
            let byte = *out.get(from + j).ok_or("a copy past what was written")?;
            out.push(byte);
        }
    }
    out.truncate(expanded);
    Ok(out)
}

#[cfg(test)]
#[path = "mac_dcmp_tests.rs"]
pub(crate) mod tests;

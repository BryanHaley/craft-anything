//! Compressed classic Mac OS resources. From System 7 on, the Resource Manager can keep a resource
//! compressed: its data starts with the tag `A8 9F 65 72`, then a header naming the size it
//! expands to and the `dcmp` resource (a decompressor) that expands it. System 7.5 compresses the
//! Finder's and the System file's code with `dcmp` 3, which [`decompress`] reads; the format was
//! worked out here from that decompressor's own code.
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
    // Version 9 keeps the decompressor's id at 12. Version 8's layout isn't read here.
    let decompressor = (version == 9).then(|| be16(data, 12).map(|v| v as i16)).flatten();
    Some(Header { version, len, expanded, decompressor })
}

/// Expand a compressed resource's data (the whole of it, tag and header included).
pub fn decompress(data: &[u8]) -> Result<Vec<u8>, FormatError> {
    let bad = |why: String| FormatError::Malformed(format!("compressed resource: {why}"));
    let h = header(data).ok_or_else(|| bad("it doesn't start with A89F6572".into()))?;
    match h.decompressor {
        Some(3) => {}
        Some(n) => return Err(FormatError::Unsupported(format!("a resource compressed with dcmp {n} (only dcmp 3 is read)"))),
        None => return Err(FormatError::Unsupported(format!("a compressed resource with a version {} header (only version 9 is read)", h.version))),
    }
    if h.expanded > MAX_EXPANDED {
        return Err(bad(format!("it says it expands to {} bytes, more than a resource can hold", h.expanded)));
    }
    let stream = data.get(h.len..).ok_or_else(|| bad("its header runs past the end".into()))?;
    dcmp3(stream, h.expanded).map_err(bad)
}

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

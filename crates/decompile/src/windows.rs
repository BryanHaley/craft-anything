//! A 64-bit Windows program taken apart so that code can be put behind it: as it is in memory, with
//! its tables of addresses the loader corrects and of how each function's frame is unwound.

use crate::field::Order;

const LITTLE: Order = Order { big: false };
/// What's known of each of a file's tables by its number.
const UNWINDING: usize = 3;
const CORRECTED: usize = 5;
/// Of a section: code that's run, read and written to, as what's put here is data too.
const EVERYTHING: u32 = 0xe000_0020;
const PAGE: u32 = 0x1000;

/// Where one function's code starts and ends, and where its unwinding is told: all from the start.
pub type Frame = [u32; 3];

#[derive(Debug, Clone, Default)]
pub struct Program {
    file: Vec<u8>,
    /// As it is in memory, from its start.
    pub memory: Vec<u8>,
    /// Where the file wants to be.
    base: u64,
    sections: Vec<Part>,
    pub frames: Vec<Frame>,
    /// Places of eight bytes that hold an address.
    pub corrected: Vec<u32>,
}

#[derive(Debug, Clone, Copy, Default)]
struct Part {
    at: u32,
    offset: u32,
    raw: u32,
}

fn word(b: &[u8], at: usize) -> Option<u32> {
    LITTLE.get(b, at, 4).map(|v| v as u32)
}

fn half(b: &[u8], at: usize) -> Option<usize> {
    LITTLE.get(b, at, 2).map(|v| v as usize)
}

/// Where the header is, when it's a program of this kind.
fn header(b: &[u8]) -> Option<usize> {
    let pe = word(b, 0x3c)? as usize;
    (b.get(..2)? == b"MZ" && b.get(pe..pe + 4)? == b"PE\0\0" && half(b, pe + 4)? == 0x8664 && half(b, pe + 24)? == 0x20b).then_some(pe)
}

impl Program {
    pub fn read(file: &[u8]) -> Option<Self> {
        let pe = header(file)?;
        let base = LITTLE.get(file, pe + 48, 8)?;
        let (size, first) = (word(file, pe + 80)?, word(file, pe + 84)? as usize);
        let mut memory = vec![0; size.next_multiple_of(PAGE) as usize];
        memory.get_mut(..first)?.copy_from_slice(file.get(..first)?);
        let (n, table) = (half(file, pe + 6)?, pe + 24 + half(file, pe + 20)?);
        let mut sections = Vec::new();
        for k in 0..n {
            let w = |o: usize| word(file, table + 40 * k + o);
            let s = Part { at: w(12)?, offset: w(20)?, raw: w(16)?.min(w(8)?.next_multiple_of(PAGE)) };
            let from = file.get(s.offset as usize..(s.offset + s.raw) as usize)?;
            memory.get_mut(s.at as usize..s.at as usize + from.len())?.copy_from_slice(from);
            sections.push(s);
        }
        let mut out = Self { file: file.to_vec(), base, sections, ..Self::default() };
        let directory = |k: usize| Some((word(file, pe + 136 + 8 * k)?, word(file, pe + 140 + 8 * k)?));
        let (at, size) = directory(UNWINDING)?;
        for k in 0..size / 12 {
            let w = |o: u32| word(&memory, (at + 12 * k + o) as usize);
            out.frames.push([w(0)?, w(4)?, w(8)?]);
        }
        let (at, size) = directory(CORRECTED)?;
        let mut p = at;
        while p + 8 <= at + size {
            let (page, n) = (word(&memory, p as usize)?, word(&memory, p as usize + 4)?);
            if n < 8 {
                break;
            }
            for k in 0..(n - 8) / 2 {
                let e = half(&memory, (p + 8 + 2 * k) as usize)? as u32;
                match e >> 12 {
                    0 => {}
                    10 => out.corrected.push(page + (e & 0xfff)),
                    _ => return None,
                }
            }
            p += n;
        }
        out.memory = memory;
        Some(out)
    }

    /// Put an address of the program's, given from its start, in eight bytes at `at`.
    pub fn whole(memory: &mut [u8], at: u32, to: u32, base: u64) -> Option<()> {
        LITTLE.put(memory, at as usize, 8, base + u64::from(to))
    }

    pub fn base(&self) -> u64 {
        self.base
    }

    /// The file it is: what's in memory behind the program goes in a section of its own, with both
    /// tables made again at its end.
    pub fn write(mut self) -> Option<Vec<u8>> {
        let pe = header(&self.file)?;
        let after = word(&self.file, pe + 80)?.next_multiple_of(PAGE);
        self.frames.sort_unstable();
        self.corrected.sort_unstable();
        self.corrected.dedup();
        let (aligned, sections) = (word(&self.file, pe + 60)?, half(&self.file, pe + 6)?);
        self.memory.resize(self.memory.len().next_multiple_of(16), 0);
        let unwinding = self.memory.len() as u32;
        self.memory.extend(self.frames.iter().flatten().flat_map(|w| w.to_le_bytes()));
        let corrected = self.memory.len() as u32;
        for page in self.corrected.chunk_by(|a, b| a / PAGE == b / PAGE) {
            let n = page.len().next_multiple_of(2);
            self.memory.extend((page[0] / PAGE * PAGE).to_le_bytes());
            self.memory.extend((8 + 2 * n as u32).to_le_bytes());
            let all = page.iter().map(|a| 0xa000 | (a % PAGE) as u16).chain([0]).take(n);
            self.memory.extend(all.flat_map(u16::to_le_bytes));
        }
        let end = self.memory.len() as u32;
        let mut out = std::mem::take(&mut self.file);
        for s in &self.sections {
            let (from, to) = (s.at as usize, s.offset as usize);
            out.get_mut(to..to + s.raw as usize)?.copy_from_slice(self.memory.get(from..from + s.raw as usize)?);
        }
        // What's behind the sections, such as what signs it, no longer holds.
        out.truncate(self.sections.iter().map(|s| s.offset + s.raw).max()? as usize);
        out.resize(out.len().next_multiple_of(aligned.max(1) as usize), 0);
        let offset = out.len() as u32;
        out.extend(self.memory.get(after as usize..)?);
        out.resize(out.len().next_multiple_of(aligned.max(1) as usize), 0);
        let raw = out.len() as u32 - offset;
        let entry = pe + 24 + half(&out, pe + 20)? + 40 * sections;
        // Is there room for one more?
        let first = self.sections.iter().filter(|s| s.raw > 0).map(|s| s.offset).min()? as usize;
        if entry + 40 > first || entry + 40 > word(&out, pe + 84)? as usize {
            return None;
        }
        out.get_mut(entry..entry + 40)?.fill(0);
        out.get_mut(entry..entry + 4)?.copy_from_slice(b".own");
        for (o, v) in [(8, end - after), (12, after), (16, raw), (20, offset), (36, EVERYTHING)] {
            LITTLE.put(&mut out, entry + o, 4, u64::from(v))?;
        }
        LITTLE.put(&mut out, pe + 6, 2, sections as u64 + 1)?;
        let tables = [(UNWINDING, unwinding, corrected - unwinding), (CORRECTED, corrected, end - corrected)];
        for (k, at, size) in tables {
            LITTLE.put(&mut out, pe + 136 + 8 * k, 4, u64::from(at))?;
            LITTLE.put(&mut out, pe + 140 + 8 * k, 4, u64::from(size))?;
        }
        LITTLE.put(&mut out, pe + 80, 4, u64::from(end.next_multiple_of(PAGE)))?;
        // Nobody checks the sum of a program, and it has no signature now.
        LITTLE.put(&mut out, pe + 88, 4, 0)?;
        LITTLE.put(&mut out, pe + 136 + 8 * 4, 8, 0)?;
        Some(out)
    }
}

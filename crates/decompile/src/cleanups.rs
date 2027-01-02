//! What a 64-bit Windows program's tables for exceptions say: which pieces of code only end a
//! function's objects when something is thrown past them, or are one of its `catch`es. The compiler
//! makes functions of them that no source has.

use crate::image::Image;
use std::collections::BTreeMap;

/// What a piece of a function is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Piece {
    End,
    Catch,
}

/// The tables as later versions write them: numbers take as many bytes as they need.
struct Packed<'a> {
    image: &'a Image,
    at: u32,
}

impl Packed<'_> {
    fn byte(&mut self) -> Option<u8> {
        let b = self.image.read(self.at, 1)?[0];
        self.at += 1;
        Some(b)
    }

    /// The lowest bits of the first byte say how many there are.
    fn number(&mut self) -> Option<u32> {
        let first = self.image.read(self.at, 1)?[0];
        let (n, shift) = match first & 0xf {
            x if x & 1 == 0 => (1, 1),
            x if x & 3 == 1 => (2, 2),
            x if x & 7 == 3 => (3, 3),
            7 => (4, 4),
            _ => {
                let v = self.image.u32(self.at + 1)?;
                self.at += 5;
                return Some(v);
            }
        };
        let b = self.image.read(self.at, n)?;
        let v = b.iter().rev().fold(0u32, |v, x| v << 8 | u32::from(*x));
        self.at += n as u32;
        Some(v >> shift)
    }

    fn word(&mut self) -> Option<u32> {
        let v = self.image.u32(self.at)?;
        self.at += 4;
        Some(v)
    }
}

/// What ends an object: the destructor, and where in the function's frame the object is.
type Ends = Vec<(u32, u32)>;

/// Every table's start: `of` a function, after what its handler is. Not each is C++'s.
fn tables(image: &Image, base: u32, unwind: u32) -> Option<u32> {
    let head = image.read(unwind, 4)?;
    let (flags, codes) = (head[0] >> 3, u32::from(head[2]));
    if flags & 3 == 0 || flags & 4 != 0 {
        return None;
    }
    let at = unwind + 4 + 2 * codes.next_multiple_of(2);
    image.u32(at).filter(|h| image.is_code(base.wrapping_add(*h)))?;
    image.u32(at + 4).map(|t| base.wrapping_add(t)).filter(|t| image.mapped(*t) && !image.is_code(*t))
}

/// The pieces a table names, or nothing when it's another kind of table.
fn old(image: &Image, base: u32, table: u32) -> Option<Vec<(u32, Piece)>> {
    let w = |k: u32| image.u32(table + 4 * k);
    if !matches!(w(0)? & 0x1fff_ffff, 0x1993_0520..=0x1993_0522) {
        return None;
    }
    let code = |a: u32| Some(base.wrapping_add(a)).filter(|a| image.is_code(*a));
    let mut out = Vec::new();
    for k in 0..w(1)?.min(4096) {
        let action = image.u32(base.wrapping_add(w(2)?) + 8 * k + 4)?;
        if action != 0 {
            out.push((code(action)?, Piece::End));
        }
    }
    for k in 0..w(3)?.min(1024) {
        let t = base.wrapping_add(w(4)?) + 20 * k;
        let all = base.wrapping_add(image.u32(t + 16)?);
        for j in 0..image.u32(t + 12)?.min(64) {
            out.push((code(image.u32(all + 20 * j + 12)?)?, Piece::Catch));
        }
    }
    Some(out)
}

fn packed(image: &Image, base: u32, table: u32, alone: &mut Ends) -> Option<Vec<(u32, Piece)>> {
    let code = |a: u32| Some(base.wrapping_add(a)).filter(|a| image.is_code(*a));
    let data = |a: u32| Some(base.wrapping_add(a)).filter(|a| image.mapped(*a) && !image.is_code(*a));
    let mut p = Packed { image, at: table };
    let head = p.byte()?;
    // One bit is of no use yet.
    if head & 0x80 != 0 {
        return None;
    }
    if head & 4 != 0 {
        p.number()?;
    }
    let ends = if head & 8 != 0 { Some(data(p.word()?)?) } else { None };
    let tries = if head & 0x10 != 0 { Some(data(p.word()?)?) } else { None };
    data(p.word()?)?;
    let mut out = Vec::new();
    if let Some(at) = ends {
        let mut u = Packed { image, at };
        for _ in 0..u.number()?.min(4096) {
            let kind = u.number()? & 3;
            if kind != 0 {
                let action = code(u.word()?)?;
                match kind {
                    // A destructor by itself, with where its object is.
                    1 | 2 => alone.push((action, u.number()?)),
                    _ => out.push((action, Piece::End)),
                }
            }
        }
    }
    if let Some(at) = tries {
        let mut t = Packed { image, at };
        for _ in 0..t.number()?.min(1024) {
            for _ in 0..3 {
                t.number()?;
            }
            let mut h = Packed { image, at: data(t.word()?)? };
            for _ in 0..h.number()?.min(64) {
                let has = h.byte()?;
                if has & 1 != 0 {
                    h.number()?;
                }
                if has & 2 != 0 {
                    h.word()?;
                }
                if has & 4 != 0 {
                    h.number()?;
                }
                out.push((code(h.word()?)?, Piece::Catch));
                for _ in 0..has >> 4 & 3 {
                    if has & 8 != 0 {
                        h.word()?
                    } else {
                        h.number()?
                    };
                }
            }
        }
    }
    Some(out)
}

/// Every such piece, with the function it's of: `all` has each function's start and where its
/// unwinding is told.
pub fn find(image: &Image, base: u32, all: &[(u32, u32)]) -> BTreeMap<u32, (u32, Piece)> {
    let mut out = BTreeMap::new();
    let mut alone: BTreeMap<(u32, u32), u32> = BTreeMap::new();
    let mut of: BTreeMap<u32, u32> = BTreeMap::new();
    for (at, unwind) in all {
        if let Some(t) = tables(image, base, *unwind) {
            let first = of.entry(t).or_insert(*at);
            *first = (*first).min(*at);
        }
    }
    for (t, at) in of {
        let mut ends = Vec::new();
        for (piece, kind) in old(image, base, t).or_else(|| packed(image, base, t, &mut ends)).unwrap_or_default() {
            out.entry(piece).or_insert((at, kind));
        }
        alone.extend(ends.into_iter().map(|e| (e, at)));
    }
    // The compiler makes a piece for a destructor by itself too, which no table has: `lea rcx,
    // [rdx + n]` or `mov rcx, [rdx + n]`, and a jump to it.
    for s in image.sections.iter().filter(|s| s.code && !alone.is_empty()) {
        let Some(code) = image.read(s.va, s.raw as usize) else { continue };
        for (k, w) in code.windows(12).enumerate() {
            let [0x48, 0x8d | 0x8b, 0x8a, a, b, c, d, 0xe9, e, f, g, h] = *w else { continue };
            let at = s.va + k as u32;
            let to = (at + 12).wrapping_add(u32::from_le_bytes([e, f, g, h]));
            if let Some(of) = alone.get(&(to, u32::from_le_bytes([a, b, c, d]))) {
                out.entry(at).or_insert((*of, Piece::End));
            }
        }
    }
    out
}

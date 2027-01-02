//! The places in code and data that a linker fills in: which bits, and what they hold for a target.

/// How a linker writes a target's address at a place.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Form {
    /// The address, in this many bytes.
    Whole(u8),
    /// How far it is from the place, plus this many bytes.
    Far(u8, i8),
    /// Bits of a word of so many bytes: the distance (from the place plus so much) or the address,
    /// shifted right.
    Branch {
        word: u8,
        mask: u32,
        shift: u8,
        from: Option<i8>,
    },
    /// The upper half in the low 16 bits of a word; `round` when the lower half is added as a signed number.
    High {
        word: u8,
        round: bool,
    },
    Low(u8),
    /// The distance from the small-data register's value.
    Small(u8),
    /// The whole distance from the table of addresses, whose address a register holds.
    Base,
    /// Half of the distance from the place, upper or lower; the lower half is added as a signed number.
    FarHigh,
    FarLow,
    /// As these two, for a number of whole words: the two lowest bits are the instruction's.
    LowWords,
    SmallWords,
    /// PowerPC: as `Small`, and the register beside it.
    SmallBase,
    /// A `bl` of two Thumb halves.
    ThumbCall,
    /// `movw` and `movt`; the first field says Thumb, the second the upper half.
    Move(bool, bool),
    /// ARM64: the page, and the place in it in units of so many bits.
    Page,
    InPage(u8),
    /// 16-bit x86: which segment, in two bytes.
    Segment,
    /// Nothing is filled in.
    Nothing,
}

/// What the numbers in a file are written as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Order {
    pub big: bool,
}

impl Order {
    pub fn get(self, b: &[u8], at: usize, n: u8) -> Option<u64> {
        let s = b.get(at..at.checked_add(usize::from(n))?)?;
        let add = |a: u64, x: &u8| a << 8 | u64::from(*x);
        Some(if self.big { s.iter().fold(0, add) } else { s.iter().rev().fold(0, add) })
    }

    pub fn put(self, b: &mut [u8], at: usize, n: u8, v: u64) -> Option<()> {
        let s = b.get_mut(at..at.checked_add(usize::from(n))?)?;
        for (k, x) in s.iter_mut().enumerate() {
            let k = if self.big { usize::from(n) - 1 - k } else { k };
            *x = (v >> (8 * k)) as u8;
        }
        Some(())
    }
}

fn sign(v: u64, bits: u32) -> i64 {
    let s = 64 - bits.clamp(1, 64);
    ((v << s) as i64) >> s
}

const THUMB_MOVE: u64 = 0x040f_70ff;

impl Form {
    pub fn bytes(self) -> u8 {
        match self {
            Self::Whole(n) | Self::Far(n, _) | Self::Low(n) | Self::Small(n) => n,
            Self::Branch { word, .. } | Self::High { word, .. } => word,
            Self::Segment => 2,
            Self::Nothing => 0,
            Self::LowWords | Self::SmallWords | Self::FarHigh | Self::FarLow => 2,
            _ => 4,
        }
    }

    /// The bits the linker writes, in the word as it is read.
    pub fn mask(self) -> u64 {
        match self {
            Self::Whole(8) | Self::Far(8, _) => u64::MAX,
            Self::Whole(n) | Self::Far(n, _) => (1 << (8 * u32::from(n))) - 1,
            Self::Base => 0xffff_ffff,
            Self::Branch { mask, .. } => u64::from(mask),
            Self::High { .. } | Self::Low(_) | Self::Small(_) | Self::FarHigh | Self::FarLow => 0xffff,
            Self::LowWords | Self::SmallWords => 0xfffc,
            Self::SmallBase => 0x1f_ffff,
            Self::ThumbCall => 0x07ff_2fff,
            Self::Move(true, _) => THUMB_MOVE,
            Self::Move(false, _) => 0xf_0fff,
            Self::Page => 0x60ff_ffe0,
            Self::InPage(_) => 0x3f_fc00,
            Self::Segment => 0xffff,
            Self::Nothing => 0,
        }
    }

    /// The word at a place. The halves of a Thumb instruction are read first half highest.
    fn word(self, o: Order, b: &[u8], at: usize) -> Option<u64> {
        match self {
            Self::ThumbCall | Self::Move(true, _) => Some(o.get(b, at, 2)? << 16 | o.get(b, at + 2, 2)?),
            _ => o.get(b, at, self.bytes()),
        }
    }

    /// Write a target's address (`to`) at the place `at` of `b`, which is loaded at `place`.
    pub fn write(self, o: Order, b: &mut [u8], at: usize, place: u32, to: u32, gp: u32) -> Option<()> {
        if matches!(self, Self::Nothing | Self::Segment) {
            return Some(());
        }
        let old = self.word(o, b, at)?;
        let far = |k: i8| i64::from(to) - i64::from(place) - i64::from(k);
        let v: u64 = match self {
            Self::Whole(_) => u64::from(to),
            Self::Far(_, k) => far(k) as u64,
            Self::Branch { mask, shift, from, .. } => {
                let v = from.map_or(i64::from(to), far) >> shift;
                (v as u64) << mask.trailing_zeros()
            }
            Self::High { round, .. } => u64::from(to.wrapping_add(if round { 0x8000 } else { 0 }) >> 16),
            Self::Low(_) | Self::LowWords => u64::from(to),
            Self::FarHigh => ((far(0) + 0x8000) >> 16) as u64,
            Self::FarLow => far(0) as u64,
            Self::Small(_) | Self::SmallWords | Self::Base => u64::from(to.wrapping_sub(gp)),
            Self::SmallBase => u64::from(to.wrapping_sub(gp) & 0xffff) | 13 << 16,
            Self::ThumbCall => {
                let v = far(4) as u64;
                // The older form keeps both of these bits set; so does the newer within 4 MB.
                let (s, hi, lo) = (v >> 24 & 1, v >> 12 & 0x3ff, v >> 1 & 0x7ff);
                let j = |b: u32| (v >> b & 1) ^ s ^ 1;
                s << 26 | hi << 16 | j(23) << 13 | j(22) << 11 | lo
            }
            Self::Move(thumb, high) => {
                let v = u64::from(if high { to >> 16 } else { to & 0xffff });
                if thumb { (v >> 12) << 16 | (v >> 11 & 1) << 26 | (v >> 8 & 7) << 12 | v & 0xff } else { (v >> 12) << 16 | v & 0xfff }
            }
            Self::Page => {
                let v = ((i64::from(to >> 12)) - i64::from(place >> 12)) as u64;
                (v & 3) << 29 | (v >> 2 & 0x7_ffff) << 5
            }
            Self::InPage(s) => u64::from((to & 0xfff) >> s) << 10,
            Self::Nothing | Self::Segment => 0,
        };
        let m = self.mask();
        let new = old & !m | v & m;
        match self {
            Self::ThumbCall | Self::Move(true, _) => {
                o.put(b, at, 2, new >> 16)?;
                o.put(b, at + 2, 2, new & 0xffff)
            }
            _ => o.put(b, at, self.bytes(), new),
        }
    }

    /// What a place says: the whole target, or the part of it that's written there.
    pub fn read(self, o: Order, b: &[u8], at: usize, place: u32, gp: u32) -> Option<Part> {
        if matches!(self, Self::Nothing | Self::Segment) {
            return None;
        }
        let w = self.word(o, b, at)?;
        let near = |v: i64, k: i8| Part::Whole((v + i64::from(place) + i64::from(k)) as u32);
        Some(match self {
            Self::Whole(_) => Part::Whole(w as u32),
            Self::Far(n, k) => near(sign(w, 8 * u32::from(n)), k),
            Self::Branch { mask, shift, from, .. } => {
                let bits = mask.count_ones();
                let v = (w & u64::from(mask)) >> mask.trailing_zeros();
                match from {
                    Some(k) => near(sign(v, bits) << shift, k),
                    // The top bits are the place's own.
                    None => Part::Whole(((v << shift) as u32) | if bits + u32::from(shift) < 32 { place & (u32::MAX << (bits + u32::from(shift))) } else { 0 }),
                }
            }
            Self::High { round, .. } => Part::High(w as u16, round),
            Self::Low(_) => Part::Low(w as u16),
            Self::LowWords => Part::Low(w as u16 & !3),
            Self::SmallWords => Part::Whole(gp.wrapping_add(sign(w & 0xfffc, 16) as u32)),
            Self::Base => Part::Whole(gp.wrapping_add(w as u32)),
            Self::Small(_) | Self::SmallBase => Part::Whole(gp.wrapping_add(sign(w & 0xffff, 16) as u32)),
            Self::ThumbCall => {
                let s = w >> 26 & 1;
                let i = |j: u32| (w >> j & 1) ^ s ^ 1;
                near(sign(s << 24 | i(13) << 23 | i(11) << 22 | (w >> 16 & 0x3ff) << 12 | (w & 0x7ff) << 1, 25), 4)
            }
            Self::Move(thumb, high) => {
                let v = if thumb { (w >> 16 & 15) << 12 | (w >> 26 & 1) << 11 | (w >> 12 & 7) << 8 | w & 0xff } else { (w >> 16 & 15) << 12 | w & 0xfff };
                if high { Part::High(v as u16, false) } else { Part::Low(v as u16) }
            }
            Self::Page => {
                let v = sign((w >> 5 & 0x7_ffff) << 2 | w >> 29 & 3, 21);
                Part::High12(((i64::from(place >> 12) + v) << 12) as u32)
            }
            Self::InPage(s) => Part::Low12((w >> 10 & 0xfff) as u32 as u16 * (1 << s)),
            Self::Nothing | Self::Segment | Self::FarHigh | Self::FarLow => return None,
        })
    }

    /// The number an object holds at the place to add to its symbol's address, for the formats that
    /// keep it there.
    pub fn held(self, o: Order, b: &[u8], at: usize) -> Option<i64> {
        let w = self.word(o, b, at)?;
        Some(match self {
            Self::Whole(n) | Self::Far(n, _) => sign(w, 8 * u32::from(n)),
            Self::Branch { mask, shift, from, .. } => {
                let v = (w & u64::from(mask)) >> mask.trailing_zeros();
                (if from.is_some() { sign(v, mask.count_ones()) } else { v as i64 }) << shift
            }
            Self::High { .. } => ((w & 0xffff) << 16) as i64,
            Self::Low(_) | Self::Small(_) => sign(w & 0xffff, 16),
            Self::Segment | Self::FarHigh | Self::FarLow => 0,
            _ => match self.read(o, b, at, 0, 0)? {
                Part::Whole(v) => i64::from(v as i32),
                Part::High(v, _) => i64::from(v) << 16,
                Part::Low(v) | Part::Low12(v) => i64::from(v),
                Part::High12(v) => i64::from(v as i32),
            },
        })
    }
}

/// What one place tells of a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    Whole(u32),
    High(u16, bool),
    Low(u16),
    High12(u32),
    Low12(u16),
}

/// The target that all of a reference's places together say, if they do.
pub fn together(parts: &[Part]) -> Option<u32> {
    let (mut high, mut low) = (None, None);
    for p in parts {
        match *p {
            Part::Whole(v) => return Some(v),
            Part::High(v, round) => high = Some((u32::from(v) << 16, round)),
            Part::High12(v) => high = Some((v, false)),
            Part::Low(v) | Part::Low12(v) => low = Some(v),
        }
    }
    let ((h, round), l) = (high?, low?);
    Some(if round { h.wrapping_add(l as i16 as u32) } else { h.wrapping_add(u32::from(l)) })
}

const fn branch(word: u8, mask: u32, shift: u8, from: i8) -> Form {
    Form::Branch { word, mask, shift, from: Some(from) }
}

/// The form of an ELF file's relocation; the flag says whether it's to the symbol's slot in the
/// table of addresses.
pub fn elf(machine: &str, kind: u32) -> Option<(Form, bool)> {
    use Form::{Far, High, InPage, Low, LowWords, Move, Nothing, Page, Small, SmallBase, SmallWords, ThumbCall, Whole};
    let here = |f: Form| Some((f, false));
    let slot = |f: Form| Some((f, true));
    match (machine, kind) {
        ("x86", 1) | ("mips", 2) | ("powerpc", 1) | ("arm", 2 | 38) | ("68k", 1) | ("sh", 1) => here(Whole(4)),
        ("x86", 2 | 4 | 10) => here(Far(4, 0)),
        ("x86", 9) => here(Form::Base),
        ("x86", 3 | 43) => slot(Form::Base),
        ("x86", 20) => here(Whole(2)),
        ("x86", 21) => here(Far(2, 0)),
        ("x86", 22) => here(Whole(1)),
        ("x86", 23) => here(Far(1, 0)),
        ("x64", 1) | ("arm64", 257) => here(Whole(8)),
        ("x64", 2 | 4) | ("arm64", 261) => here(Far(4, 0)),
        ("x64", 9 | 41 | 42) => slot(Far(4, 0)),
        ("x64", 10 | 11) | ("arm64", 258) => here(Whole(4)),
        ("x64", 24) => here(Far(8, 0)),
        ("mips", 4) => here(Form::Branch { word: 4, mask: 0x3ff_ffff, shift: 2, from: None }),
        ("mips", 5) => here(High { word: 4, round: true }),
        ("mips", 6) => here(Low(4)),
        ("mips", 7 | 8) => here(Small(4)),
        ("mips", 9 | 11) => slot(Small(4)),
        ("mips", 10) => here(branch(4, 0xffff, 2, 0)),
        ("powerpc", 2) => here(Form::Branch { word: 4, mask: 0x3ff_fffc, shift: 2, from: None }),
        ("powerpc", 3 | 4) => here(Low(2)),
        ("powerpc", 5) => here(High { word: 2, round: false }),
        ("powerpc", 6) => here(High { word: 2, round: true }),
        ("powerpc", 14) => slot(Small(2)),
        ("powerpc", 250) => here(Form::FarLow),
        ("powerpc", 252) => here(Form::FarHigh),
        ("powerpc", 10 | 18 | 23) => here(branch(4, 0x3ff_fffc, 2, 0)),
        ("powerpc", 11) => here(branch(4, 0xfffc, 2, 0)),
        ("powerpc", 26) => here(Far(4, 0)),
        ("powerpc", 32) => here(Small(2)),
        ("powerpc", 108 | 109) => here(SmallBase),
        ("powerpc64", 38) => here(Whole(8)),
        ("powerpc64", 1) => here(Whole(4)),
        ("powerpc64", 26) => here(Far(4, 0)),
        ("powerpc64", 44) => here(Far(8, 0)),
        ("powerpc64", 4) => here(Low(2)),
        ("powerpc64", 5) => here(High { word: 2, round: false }),
        ("powerpc64", 6) => here(High { word: 2, round: true }),
        ("powerpc64", 57) => here(LowWords),
        ("powerpc64", 10) => here(branch(4, 0x3ff_fffc, 2, 0)),
        ("powerpc64", 11) => here(branch(4, 0xfffc, 2, 0)),
        ("powerpc64", 47 | 48) => here(Small(2)),
        ("powerpc64", 63 | 64) => here(SmallWords),
        ("arm", 24) => here(Form::Base),
        ("arm", 25) => here(Far(4, 0)),
        ("arm", 26) => slot(Form::Base),
        ("arm", 27) => here(branch(4, 0xff_ffff, 2, 0)),
        ("arm", 1 | 28 | 29) => here(branch(4, 0xff_ffff, 2, 0)),
        ("arm", 3) => here(Far(4, 0)),
        ("arm", 10 | 30) => here(ThumbCall),
        ("arm", 40) | ("arm" | "x86" | "x64" | "powerpc" | "mips" | "68k" | "powerpc64" | "sh" | "arm64", 0) => here(Nothing),
        ("arm", 43) => here(Move(false, false)),
        ("arm", 44) => here(Move(false, true)),
        ("arm", 47) => here(Move(true, false)),
        ("arm", 48) => here(Move(true, true)),
        ("arm", 102) => here(branch(2, 0x7ff, 1, 4)),
        ("arm", 96) => slot(Far(4, 0)),
        ("arm64", 275) => here(Page),
        ("arm64", 277 | 278) => here(InPage(0)),
        ("arm64", 284) => here(InPage(1)),
        ("arm64", 285) => here(InPage(2)),
        ("arm64", 286) => here(InPage(3)),
        ("arm64", 299) => here(InPage(4)),
        ("arm64", 282 | 283) => here(branch(4, 0x3ff_ffff, 2, 0)),
        ("arm64", 311) => slot(Page),
        ("arm64", 312) => slot(InPage(3)),
        ("68k", 2) => here(Whole(2)),
        ("68k", 3) => here(Whole(1)),
        ("68k", 4) | ("sh", 2) => here(Far(4, 0)),
        ("68k", 5) => here(Far(2, 0)),
        ("68k", 6) => here(Far(1, 0)),
        ("sh", 4) => here(branch(2, 0xfff, 1, 4)),
        _ => None,
    }
}

/// The same for a COFF file's.
pub fn coff(machine: &str, kind: u32) -> Option<Form> {
    Some(match (machine, kind) {
        ("x86", 6) | ("x64", 2) => Form::Whole(4),
        ("x86", 0x14) => Form::Far(4, 4),
        ("x64", 1) => Form::Whole(8),
        // How far it is from where the whole file is.
        ("x64", 3) => Form::Base,
        ("powerpc64", 2) => Form::Whole(4),
        ("powerpc64", 6) => branch(4, 0x3ff_fffc, 2, 0),
        ("powerpc64", 16) => Form::High { word: 4, round: true },
        ("powerpc64", 17) => Form::Low(4),
        ("x64", 4..=9) => Form::Far(4, kind as i8),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whatever is written at a place reads back as the target it was written for.
    #[test]
    fn a_target_written_is_the_target_read() {
        let (place, to, gp) = (0x0040_1000, 0x0041_9abc, 0x0041_8000);
        let lone = [
            ("x86", 1),
            ("x86", 2),
            ("x64", 1),
            ("x64", 2),
            ("mips", 4),
            ("mips", 7),
            ("powerpc", 10),
            ("powerpc", 109),
            ("arm", 28),
            ("arm", 10),
            ("arm64", 283),
        ];
        let pairs = [
            (("mips", 5), ("mips", 6)),
            (("powerpc", 6), ("powerpc", 4)),
            (("powerpc", 5), ("powerpc", 4)),
            (("arm", 44), ("arm", 43)),
            (("arm", 48), ("arm", 47)),
            (("arm64", 275), ("arm64", 277)),
        ];
        for big in [false, true] {
            let o = Order { big };
            let round = |(m, k): (&str, u32)| {
                let f = elf(m, k).expect("a known kind").0;
                let mut b = [0u8; 8];
                f.write(o, &mut b, 0, place, to, gp).expect("room");
                f.read(o, &b, 0, place, gp).expect("a part")
            };
            for k in lone {
                assert_eq!(together(&[round(k)]), Some(to), "{k:?} big {big}");
            }
            for (h, l) in pairs {
                assert_eq!(together(&[round(h), round(l)]), Some(to), "{h:?} {l:?} big {big}");
            }
        }
    }

    /// A linker changes only the bits a field has.
    #[test]
    fn the_rest_of_the_instruction_stays() {
        let o = Order { big: true };
        let mut b = 0x4800_0001u32.to_be_bytes();
        elf("powerpc", 10).expect("bl").0.write(o, &mut b, 0, 0x1000, 0x2000, 0).expect("room");
        assert_eq!(u32::from_be_bytes(b), 0x4800_1001);
    }
}

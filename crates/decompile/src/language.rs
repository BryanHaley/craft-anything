//! The language source is written in, as one compiler takes it: how its types and declarations are
//! spelled. A compiler of another language (Rust) is another way to write the same tree, so nothing
//! before the printer knows of this.

use crate::tree::Ty;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Language {
    /// C++: classes, functions told apart by what they take, `extern "C"`.
    pub plus: bool,
    /// How a function that never comes back is declared: what goes before, and after.
    pub never: (&'static str, &'static str),
    /// Keeps a `static` function from being put in its callers, where the compiler knows how.
    pub apart: &'static str,
    /// Visual C++'s own words: `__declspec`, `__asm`, `#pragma intrinsic`.
    pub visual: bool,
    /// A whole number of eight bytes, and what ends one written out.
    pub long: &'static str,
    pub unsigned_long: &'static str,
    pub suffix: &'static str,
    /// A signed whole number of one byte.
    pub byte: &'static str,
    /// The type of a size.
    pub size: &'static str,
    /// Addresses have eight bytes.
    pub wide: bool,
    /// Numbers of names its compiler puts in the frame the last declared first, where it goes by
    /// names; none where it doesn't.
    pub names: &'static [u16],
}

/// Visual C++ up to 6 keeps a scope's names in sixteen lists by a sum of their letters, and gives
/// them places list by list. These are in one list of 4.0's and of the later ones'.
pub const TO_SIX: &[u16] = &[
    1778, 1784, 1790, 1838, 1844, 1850, 1878, 1884, 1890, 1904, 1910, 1938, 1944, 1950, 1978, 1984, 1990, 2378, 2384, 2390, 2438, 2444, 2450, 2478, 2484, 2490,
    2504, 2510, 2538, 2544, 2550, 2578, 2584, 2590, 2604, 2610, 2638, 2644, 2650, 2678, 2684, 2690, 2704, 2710, 2738, 2744, 2750, 2804, 2810, 3038, 3044, 3050,
    3078, 3084, 3090, 3104, 3110, 3138, 3144, 3150, 3178, 3184, 3190, 3204, 3210, 3238, 3244, 3250, 3278, 3284, 3290, 3304, 3310, 3338, 3344, 3350, 3404, 3410,
];

/// The same for .NET 2002 to 2010, which sum them another way.
pub const TO_TEN: &[u16] = &[
    1, 23, 27, 47, 55, 62, 73, 86, 87, 100, 104, 108, 142, 146, 192, 196, 221, 225, 229, 230, 234, 238, 302, 306, 353, 357, 392, 396, 403, 407, 482, 486, 491,
    495, 499, 510, 514, 518, 543, 547, 573, 577, 621, 625, 629, 651, 655, 659, 673, 677, 682, 686, 710, 714, 718, 730, 734, 738, 800, 804, 808, 813, 817, 832,
    836, 843, 847, 872, 876, 881, 885, 889, 933, 937, 1000, 1082, 1093, 1104, 1109, 1112, 1119, 1123, 1135, 1146, 1163, 1165, 1175, 1187, 1190, 1203, 1221,
    1228, 1234, 1272, 1282, 1305, 1320, 1352, 1393, 1397, 1398, 1406, 1417, 1429, 1441, 1462, 1475, 1498, 1517, 1525, 1541, 1604, 1633, 1657, 1660, 1665,
];

/// What Visual C++ takes as C++.
pub const VISUAL: Language = Language {
    plus: true,
    never: ("__declspec(noreturn) ", ""),
    apart: "__declspec(noinline) ",
    visual: true,
    long: "__int64",
    unsigned_long: "unsigned __int64",
    suffix: "i64",
    byte: "char",
    size: "unsigned int",
    wide: false,
    names: &[],
};

/// C as nearly every compiler takes it. Whether plain `char` has a sign is up to the processor.
pub const PLAIN: Language = Language {
    plus: false,
    never: ("", ""),
    apart: "",
    visual: false,
    long: "long long",
    unsigned_long: "unsigned long long",
    suffix: "LL",
    byte: "signed char",
    size: "unsigned int",
    wide: false,
    names: &[],
};

impl Language {
    pub fn name(&self, t: Ty) -> &'static str {
        match t {
            Ty::Bool if !self.plus => "unsigned char",
            Ty::Int(1, true) => self.byte,
            Ty::Int(8, true) => self.long,
            Ty::Int(8, false) => self.unsigned_long,
            t => t.name(),
        }
    }

    /// The whole number an address fits.
    pub fn word(&self) -> Ty {
        Ty::Int(if self.wide { 8 } else { 4 }, true)
    }

    /// What goes before a function whose name isn't changed by what it takes.
    pub fn linkage(&self) -> &'static str {
        if self.plus { "extern \"C\" " } else { "" }
    }

    pub fn list(&self, types: &[Ty], varargs: bool) -> String {
        let mut out: Vec<&str> = types.iter().map(|t| self.name(*t)).collect();
        if varargs {
            out.truncate(1);
            out.push("...");
        }
        out.join(", ")
    }

    pub fn number(&self, v: i64, t: Ty) -> String {
        if t.size() == 8 {
            // The lowest has no way to be written whole.
            return if v == i64::MIN && !self.visual { format!("(-{}{1} - 1{1})", i64::MAX, self.suffix) } else { format!("{v}{}", self.suffix) };
        }
        if v == i64::from(i32::MIN) {
            return "0x80000000".to_string();
        }
        if v > 0xffff { format!("0x{v:x}") } else { v.to_string() }
    }
}

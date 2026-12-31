//! The language source is written in, as one compiler takes it: how its types and declarations are
//! spelled. A compiler of another language (Rust) is another way to write the same tree, so nothing
//! before the printer knows of this.

use crate::tree::Ty;

/// Which way a function's variables go on the stack, in the order they're declared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Places {
    #[default]
    Unknown,
    Up,
    Down,
    /// Down, and those kept in registers have their places all the same.
    All,
}

/// When a `return` under a condition goes out of the way ([`crate::plain::late`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Late {
    #[default]
    Never,
    /// Where the other way is one straight run of statements.
    Straight,
    Always,
}

/// How a function is given the convention a compiler chose for one no other file calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Own {
    #[default]
    Nothing,
    /// GCC's `regparm` with their number.
    Regparm,
    /// `fastcall`, which is the same while there's nothing on the stack; with more, only a
    /// function no other file can call has it.
    Fastcall,
}

/// What a compiler does with code that shows in how the source was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Habits {
    /// The same instructions at the end of two ways that meet are put there once.
    pub tails: bool,
    /// Of two sides that could go either way round, a variable alone goes last. Two that both read
    /// memory trade places, for a sum when they're read through plain pointers and for equality
    /// when they're members of structures.
    pub turns: bool,
    /// A loop that counts to a number is tested for being there, not for being past it.
    pub counts: bool,
    /// A loop whose counter nothing looks at counts down to nothing.
    pub reverses: bool,
    pub places: Places,
    /// Memory read twice with nothing written between is read once, so one value used twice was
    /// written as read twice.
    pub rereads: bool,
    /// A variable is only brought back from the stack to the result's register to be given back.
    pub spares: bool,
    /// Registers for what isn't a variable are taken in turn: see [`crate::numbered`].
    pub numbers: bool,
    /// Of the stores at the end through one pointer, the last, which is the last to need it, is done
    /// at this place among them, counted from one. Zero when they keep their order.
    pub last_store: u8,
    /// What's worked out for addresses is found to be the same wherever it's written: `a[i]` twice
    /// has one `i * 4`. Of two such products added in an address, the last is worked out first.
    pub scales: bool,
    /// Each variable is put in its place on the stack whenever it's set, so what never is was
    /// written out where it's used, each time.
    pub spelled: bool,
    /// A `return` in the middle goes its own way out, and what comes after doesn't wait for it.
    pub leaves: bool,
    /// `a + (b + 5)` is worked out as `(a + 5) + b`, and the other way round.
    pub regroups: bool,
    /// Memory read twice is read once, and the second time is a copy of the register it's in.
    pub again: bool,
    /// A sum of two variables and a number is kept in the order it's written, the number last in
    /// what the compiler makes of `a[i]`.
    pub last: bool,
    /// A library function that gives back its first argument is only jumped to where that isn't
    /// given back: it's known without the call.
    pub echoes: bool,
    /// Nothing was optimised: each variable stays in memory.
    pub plain: bool,
    /// Numbers of names its compiler puts in the frame the last declared first, where it goes by
    /// names; none where it doesn't.
    pub names: &'static [u16],
    /// A `switch` takes each case's number off what's left after the one before: tests that don't
    /// were written as conditions.
    pub takes: bool,
    /// Makes other code of two of the same `return`, one in a branch, than of the last alone.
    pub twice: bool,
    /// Keeps a `static` function from being put in its callers, where the compiler knows how.
    pub apart: &'static str,
    pub late: Late,
    /// Memory read on one way and written on the other is read on the way it wasn't yet, to have it
    /// where they meet: the source reads it there.
    pub reads_early: bool,
    /// Compares unsigned numbers and pointers as such even when it only asks whether they're the same.
    pub signs: bool,
    /// Takes numbers of different sizes to be at different places.
    pub strict: bool,
    pub own: Own,
    /// Looks at a file's own functions before their callers: what goes before one of them that's
    /// put in front ([`crate::seen::in_front`]).
    pub front: Option<&'static str>,
    /// Every `return` has a way out of its own: what several ways bring to one is one expression.
    pub alone: bool,
    /// Keeps a variable where the source has it, so a copy of one is a statement: what needs none is
    /// one variable ([`crate::merge`]).
    pub merges: bool,
    /// Puts a loop's test after its body, so one that comes first was an `if` with a `break`.
    pub tests_last: bool,
    /// Of two instructions done on opposite conditions, the first is the source's `else`.
    pub elses_first: bool,
    /// Multiplies the source's second number by its first.
    pub second_first: bool,
    /// Makes room on the stack by pushing registers for arguments that hold none.
    pub rooms: bool,
    /// Has no `__builtin_va_start` yet, only `__builtin_next_arg`.
    pub next: bool,
    /// `()` says a function takes nothing, as C has it since 2023: one called several ways goes by a
    /// name for each, and by its own in the object, with this before it.
    pub bare: Option<&'static str>,
}

impl Habits {
    pub const NONE: Self = Self {
        tails: false,
        turns: false,
        counts: false,
        reverses: false,
        places: Places::Unknown,
        rereads: false,
        spares: false,
        leaves: false,
        again: false,
        regroups: false,
        last: false,
        echoes: false,
        numbers: false,
        last_store: 0,
        scales: false,
        spelled: false,
        plain: false,
        names: &[],
        takes: false,
        twice: false,
        apart: "",
        late: Late::Never,
        signs: false,
        reads_early: false,
        strict: false,
        own: Own::Nothing,
        front: None,
        alone: false,
        merges: false,
        tests_last: false,
        rooms: false,
        elses_first: false,
        second_first: false,
        next: false,
        bare: None,
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Language {
    /// C++: classes, functions told apart by what they take, `extern "C"`.
    pub plus: bool,
    /// Its compiler takes C++ too, which is written where the program shows it was
    /// ([`crate::classes::Classes::certain`]).
    pub both: bool,
    /// How a function that never comes back is declared: what goes before, and after.
    pub never: (&'static str, &'static str),
    /// Takes `__attribute__((aligned))`, and goes by it: data known only as bytes is read a byte
    /// at a time where the processor can't do more at any address.
    pub aligns: bool,
    /// What says that no other file has a thing, after its declaration.
    pub ours: &'static str,
    /// Visual C++'s own words: `__declspec`, `__asm`, `#pragma intrinsic`.
    pub visual: bool,
    /// A whole number of eight bytes, and what ends one written out.
    pub long: &'static str,
    pub unsigned_long: &'static str,
    pub suffix: &'static str,
    /// A signed whole number of one byte.
    pub byte: &'static str,
    /// Code and what's only read may be anywhere, and their addresses are worked out: which data
    /// that is has to be said.
    pub moves: bool,
    /// Takes GCC's `__attribute__`.
    pub attributes: bool,
    /// The type of a size.
    pub size: &'static str,
    /// Addresses have eight bytes.
    pub wide: bool,
    /// An `int` and an address have two bytes, a `long` four: [`crate::short`] says what they are
    /// before they're written.
    pub short: bool,
    /// An address has two words unless it says otherwise, as the larger memory models of DOS have it.
    pub far: bool,
    /// `\n` is what others write as `\r`, and the other way round.
    pub returns: bool,
    pub habits: Habits,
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
    both: false,
    never: ("__declspec(noreturn) ", ""),
    aligns: false,
    ours: "",
    visual: true,
    long: "__int64",
    unsigned_long: "unsigned __int64",
    suffix: "i64",
    byte: "char",
    attributes: false,
    moves: false,
    size: "unsigned int",
    wide: false,
    short: false,
    far: false,
    returns: false,
    habits: Habits { takes: true, apart: "__declspec(noinline) ", ..Habits::NONE },
};

/// C as nearly every compiler takes it. Whether plain `char` has a sign is up to the processor.
pub const PLAIN: Language = Language {
    plus: false,
    both: false,
    never: ("", ""),
    aligns: false,
    ours: "",
    visual: false,
    long: "long long",
    unsigned_long: "unsigned long long",
    suffix: "LL",
    byte: "signed char",
    attributes: false,
    moves: false,
    size: "unsigned int",
    wide: false,
    short: false,
    far: false,
    returns: false,
    habits: Habits::NONE,
};

impl Language {
    pub fn name(&self, t: Ty) -> &'static str {
        // Where every address is alike, that's a pointer to anything.
        if t == Ty::Far && !self.far {
            return "void *";
        }
        match t {
            Ty::Bool if !self.plus => "unsigned char",
            Ty::Int(1, true) => self.byte,
            Ty::Int(8, true) => self.long,
            Ty::Int(8, false) => self.unsigned_long,
            t => t.name(),
        }
    }

    /// What goes before a function that takes so many arguments in registers of its compiler's choice.
    pub fn owned(&self, registers: u32, stack: bool) -> String {
        match self.habits.own {
            Own::Fastcall if stack => String::new(),
            Own::Nothing => String::new(),
            Own::Regparm => format!("__attribute__((regparm({registers}))) "),
            Own::Fastcall => "__attribute__((fastcall)) ".into(),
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

    /// A type's name, a class's too.
    pub fn named(&self, t: Ty) -> String {
        t.class().unwrap_or_else(|| self.name(t).to_string())
    }

    pub fn list(&self, types: &[Ty], varargs: bool) -> String {
        let mut out: Vec<String> = types.iter().map(|t| self.named(*t)).collect();
        if varargs {
            out.truncate(1);
            out.push("...".to_string());
        }
        out.join(", ")
    }

    /// Bytes of an `int`.
    pub fn int(&self) -> u32 {
        if self.short { 2 } else { 4 }
    }

    pub fn number(&self, v: i64, t: Ty) -> String {
        if self.short {
            return match t {
                // Each half is a word with its sign above it.
                Ty::Int(8, _) => format!("{}L", ((v >> 32 << 16) | v & 0xffff) as i32),
                _ if v as i16 == i16::MIN || matches!(t, Ty::Int(4, false)) && v as i16 > 255 || matches!(t, Ty::Int(4, false)) && (v as i16) < 0 => {
                    format!("0x{:x}", v as u16)
                }
                _ => (v as i16).to_string(),
            };
        }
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

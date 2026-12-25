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
    /// The same for those kept in registers: each has its place all the same.
    Down,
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
    /// Each way back is put where it's written, so a value kept for one way out at the end shows.
    pub returns: bool,
    /// What's worked out for addresses is found to be the same wherever it's written: `a[i]` twice
    /// has one `i * 4`. Of two such products added in an address, the last is worked out first.
    pub scales: bool,
    /// Each variable is put in its place on the stack whenever it's set, so what never is was
    /// written out where it's used, each time.
    pub spelled: bool,
    /// Nothing was optimised: each variable stays in memory.
    pub plain: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Language {
    /// C++: classes, functions told apart by what they take, `extern "C"`.
    pub plus: bool,
    /// How a function that never comes back is declared: what goes before, and after.
    pub never: (&'static str, &'static str),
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
    pub habits: Habits,
}

/// What Visual C++ takes as C++.
pub const VISUAL: Language = Language {
    plus: true,
    never: ("__declspec(noreturn) ", ""),
    visual: true,
    long: "__int64",
    unsigned_long: "unsigned __int64",
    suffix: "i64",
    byte: "char",
    size: "unsigned int",
    wide: false,
    habits: Habits {
        tails: false,
        turns: false,
        counts: false,
        reverses: false,
        places: Places::Unknown,
        rereads: false,
        spares: false,
        numbers: false,
        last_store: 0,
        returns: false,
        scales: false,
        spelled: false,
        plain: false,
    },
};

/// C as nearly every compiler takes it. Whether plain `char` has a sign is up to the processor.
pub const PLAIN: Language = Language {
    plus: false,
    never: ("", ""),
    visual: false,
    long: "long long",
    unsigned_long: "unsigned long long",
    suffix: "LL",
    byte: "signed char",
    size: "unsigned int",
    wide: false,
    habits: Habits {
        tails: false,
        turns: false,
        counts: false,
        reverses: false,
        places: Places::Unknown,
        rereads: false,
        spares: false,
        numbers: false,
        last_store: 0,
        returns: false,
        scales: false,
        spelled: false,
        plain: false,
    },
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

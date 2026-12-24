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
    /// The type of a size.
    pub size: &'static str,
    /// Addresses have eight bytes.
    pub wide: bool,
}

/// What Visual C++ takes as C++.
pub const VISUAL: Language = Language {
    plus: true,
    never: ("__declspec(noreturn) ", ""),
    ours: "",
    aligns: false,
    visual: true,
    long: "__int64",
    unsigned_long: "unsigned __int64",
    suffix: "i64",
    byte: "char",
    size: "unsigned int",
    wide: false,
};

/// C as nearly every compiler takes it. Whether plain `char` has a sign is up to the processor.
pub const PLAIN: Language = Language {
    plus: false,
    never: ("", ""),
    ours: "",
    aligns: false,
    visual: false,
    long: "long long",
    unsigned_long: "unsigned long long",
    suffix: "LL",
    byte: "signed char",
    size: "unsigned int",
    wide: false,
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

//! Calling conventions as data: where arguments and results go, and what a call leaves alone.
//! Registers go by SLEIGH's names.

/// One convention of one processor.
#[derive(Debug, Clone, Copy)]
pub struct Abi {
    pub name: &'static str,
    pub processor: &'static str,
    /// Registers whole-number arguments go in, in order.
    pub ints: &'static [&'static str],
    pub floats: &'static [&'static str],
    /// Room for variables on the stack ends at a multiple of this from the caller's, where the
    /// registers kept don't fill it.
    pub frame: i32,
    /// Registers a compiler puts arguments in for a function only the file itself calls, in order.
    pub inner: &'static [&'static str],
    /// The n-th argument has the n-th register of one kind or the other, not the next free one.
    pub shared: bool,
    /// A register for arguments is the callee's own only when there's an argument in it: a call
    /// leaves the others as they were.
    pub spares: bool,
    /// Each register argument has a place of its own on the stack, before the others'.
    pub homes: bool,
    /// The bytes between the stack pointer at a function's first instruction and its first
    /// argument on the stack, homes included.
    pub first: i32,
    /// Bytes a call instruction pushes.
    pub pushes: i32,
    pub result: &'static str,
    /// The upper half of a result of two words.
    pub upper: Option<&'static str>,
    pub float: Option<&'static str>,
    /// Its unit for fractions has none of eight bytes: those go where whole numbers of that size do.
    pub single: bool,
    /// Registers a function leaves as they were.
    pub kept: &'static [&'static str],
    pub link: Option<&'static str>,
    /// Always zero.
    pub zero: Option<&'static str>,
    /// Only the assembler uses it, and the compiler for what no variable is kept in.
    pub own: Option<&'static str>,
    /// Registers some compilers take in turn, in that order, for what no variable is kept in.
    pub ring: &'static [&'static str],
    /// Copies a structure by loading several words and then storing them: how many bytes the
    /// smallest worth calling one has. Wide registers that no number needs say it by themselves.
    pub copies: u32,
    /// Hold the address small data is found from.
    pub small: &'static [&'static str],
    /// Bytes of a whole-number register.
    pub word: u32,
    /// Bytes of an address.
    pub address: u32,
    /// Says how many registers for fractions a call uses, to a function that takes any number.
    pub variadic: Option<&'static str>,
    /// A comparison is an instruction of its own, and nothing remembers how a subtraction came out.
    pub apart: bool,
    /// Fractions, and numbers side by side, are in wide registers of their own, and putting half a
    /// register clears the other half.
    pub vectors: bool,
    /// Comparisons leave flags, or bits of a register, that are looked at in many ways, and bits are
    /// moved and masked in one instruction ([`crate::bits`]).
    pub flags: bool,
    /// Numbers that don't fit an instruction are kept among the code.
    pub pools: bool,
    /// A number in two registers starts in the first, the third, and so on.
    pub aligned: bool,
    /// A pointer to a function points to its address and what its registers must hold.
    pub described: bool,
    /// A number of eight bytes is put in a register by another instruction than one of four, told
    /// apart by the top bit.
    pub halves: bool,
    /// Arithmetic is done on whole registers, whatever the number in them.
    pub whole: bool,
    /// Registers for fractions hold eight bytes whatever is in them: one of four is widened as it's
    /// loaded, and arithmetic on such rounds what it gives.
    pub singles: bool,
    /// Bits of a code address that say something else (Thumb code).
    pub odd: u32,
    /// 32-bit Visual C++'s, whose functions tell theirs apart by their code ([`crate::shape`]).
    pub visual: bool,
    /// Its words have two bytes and are read as four ([`crate::short`]). Those of four are worked
    /// on in halves, and every variable on the stack is there each time it's used.
    pub short: bool,
}

const BASE: Abi = Abi {
    name: "",
    processor: "",
    ints: &[],
    floats: &[],
    frame: 0,
    inner: &[],
    shared: false,
    spares: false,
    homes: false,
    first: 0,
    pushes: 0,
    result: "",
    upper: None,
    float: None,
    single: false,
    kept: &[],
    link: None,
    zero: None,
    own: None,
    ring: &[],
    copies: 16,
    small: &[],
    word: 4,
    address: 4,
    variadic: None,
    vectors: false,
    odd: 0,
    visual: false,
    flags: false,
    pools: false,
    aligned: false,
    described: false,
    whole: false,
    halves: false,
    singles: false,
    apart: false,
    short: false,
};

const MIPS: Abi = Abi {
    name: "mips-o32",
    processor: "mips",
    ints: &["a0", "a1", "a2", "a3"],
    floats: &["f12", "f14"],
    shared: true,
    homes: true,
    result: "v0",
    upper: Some("v1"),
    float: Some("f0"),
    kept: &["s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "f20", "f21", "f22", "f23", "f24", "f25", "f26", "f27", "f28", "f29", "f30", "f31"],
    link: Some("ra"),
    zero: Some("zero"),
    own: Some("at"),
    ring: &["t6", "t7", "t8", "t9", "t0", "t1", "t2", "t3", "t4", "t5"],
    copies: 4,
    small: &["gp"],
    apart: true,
    ..BASE
};

/// The convention of Sony's consoles' own compilers from the PlayStation 2 on.
const MIPS_EABI: Abi = Abi {
    name: "mipsel-eabi",
    processor: "mipsel",
    ints: &["a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3"],
    floats: &["f12", "f13", "f14", "f15", "f16", "f17", "f18", "f19"],
    shared: false,
    homes: false,
    single: true,
    ..MIPS
};

const ARM: Abi = Abi {
    name: "arm",
    processor: "arm",
    ints: &["r0", "r1", "r2", "r3"],
    result: "r0",
    upper: Some("r1"),
    kept: &["r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "d8", "d9", "d10", "d11", "d12", "d13", "d14", "d15"],
    link: Some("lr"),
    odd: 1,
    flags: true,
    pools: true,
    aligned: true,
    ..BASE
};

const SH: Abi = Abi {
    name: "sh",
    processor: "sh",
    ints: &["r4", "r5", "r6", "r7"],
    floats: &["fr4", "fr5", "fr6", "fr7", "fr8", "fr9", "fr10", "fr11"],
    result: "r0",
    upper: Some("r1"),
    float: Some("fr0"),
    kept: &["r8", "r9", "r10", "r11", "r12", "r13", "r14", "fr12", "fr13", "fr14", "fr15"],
    link: Some("pr"),
    ..BASE
};

const POWERPC: Abi = Abi {
    name: "powerpc-eabi",
    processor: "powerpc",
    ints: &["r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10"],
    floats: &["f1", "f2", "f3", "f4", "f5", "f6", "f7", "f8"],
    first: 8,
    result: "r3",
    upper: Some("r4"),
    float: Some("f1"),
    kept: &[
        "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "r26", "r27", "r28", "r29", "r30", "r31", "f14", "f15", "f16",
        "f17", "f18", "f19", "f20", "f21", "f22", "f23", "f24", "f25", "f26", "f27", "f28", "f29", "f30", "f31", "cr2", "cr3", "cr4",
    ],
    link: Some("LR"),
    small: &["r13", "r2"],
    singles: true,
    flags: true,
    aligned: true,
    ..BASE
};

/// Code told not to use the processor for fractions.
const POWERPC_SOFT: Abi = Abi { name: "powerpc-soft", floats: &[], float: None, singles: false, ..POWERPC };

const POWERPC64: Abi = Abi {
    name: "powerpc64-elf",
    processor: "powerpc64",
    floats: &["f1", "f2", "f3", "f4", "f5", "f6", "f7", "f8", "f9", "f10", "f11", "f12", "f13"],
    homes: true,
    first: 48,
    upper: None,
    word: 8,
    address: 8,
    described: true,
    ..POWERPC
};

const X64: Abi = Abi {
    name: "x64-sysv",
    processor: "x64",
    ints: &["RDI", "RSI", "RDX", "RCX", "R8", "R9"],
    floats: &["XMM0", "XMM1", "XMM2", "XMM3", "XMM4", "XMM5", "XMM6", "XMM7"],
    first: 8,
    pushes: 8,
    result: "RAX",
    upper: Some("RDX"),
    float: Some("XMM0"),
    kept: &["RBX", "RBP", "R12", "R13", "R14", "R15"],
    variadic: Some("RAX"),
    word: 8,
    address: 8,
    vectors: true,
    ..BASE
};

const X86: Abi = Abi {
    name: "x86-cdecl",
    processor: "x86",
    first: 4,
    pushes: 4,
    result: "EAX",
    upper: Some("EDX"),
    float: Some("ST0"),
    kept: &["EBX", "ESI", "EDI", "EBP"],
    ..BASE
};

/// Every convention known; the first of a processor is its usual one.
pub const ABIS: &[Abi] = &[
    MIPS,
    Abi { name: "mipsel-o32", processor: "mipsel", ..MIPS },
    // With no processor for fractions, as the PlayStation: they go as whole numbers do.
    Abi { name: "mipsel-soft", processor: "mipsel", floats: &[], float: None, ..MIPS },
    MIPS_EABI,
    Abi { name: "mipsee-eabi", processor: "mipsee", word: 8, upper: None, ..MIPS_EABI },
    POWERPC,
    POWERPC_SOFT,
    POWERPC64,
    // Registers of eight bytes and addresses of four.
    // The Mac's: room for every argument in a register, and data by way of a table r2 points into.
    Abi { name: "ppc-mac", floats: POWERPC64.floats, homes: true, first: 24, aligned: false, small: &["r2"], ..POWERPC },
    Abi { name: "xbox360", first: 16, small: &[], address: 4, described: false, whole: true, ..POWERPC64 },
    ARM,
    Abi { name: "thumb", processor: "thumb", ..ARM },
    Abi { name: "arm-vfp", floats: &["s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7"], float: Some("s0"), ..ARM },
    Abi {
        name: "arm64",
        processor: "arm64",
        ints: &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
        floats: &["q0", "q1", "q2", "q3", "q4", "q5", "q6", "q7"],
        result: "x0",
        upper: Some("x1"),
        float: Some("q0"),
        kept: &["x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "d8", "d9", "d10", "d11", "d12", "d13", "d14", "d15"],
        link: Some("x30"),
        halves: true,
        flags: true,
        word: 8,
        address: 8,
        ..BASE
    },
    X64,
    Abi {
        name: "x64-windows",
        ints: &["RCX", "RDX", "R8", "R9"],
        floats: &["XMM0", "XMM1", "XMM2", "XMM3"],
        shared: true,
        homes: true,
        upper: None,
        variadic: None,
        kept: &["RBX", "RBP", "RSI", "RDI", "R12", "R13", "R14", "R15", "XMM6", "XMM7", "XMM8", "XMM9", "XMM10", "XMM11", "XMM12", "XMM13", "XMM14", "XMM15"],
        ..X64
    },
    Abi {
        name: "68k",
        processor: "68k",
        first: 4,
        pushes: 4,
        result: "D0",
        upper: Some("D1"),
        float: Some("FP0"),
        kept: &["D2", "D3", "D4", "D5", "D6", "D7", "A2", "A3", "A4", "A5", "A6"],
        ..BASE
    },
    X86,
    Abi { name: "x86-visual", visual: true, ..X86 },
    // Every compiler for DOS, but Watcom's.
    Abi { name: "x86-16-cdecl", processor: crate::short::NAME, kept: &["ESI", "EDI", "EBP"], short: true, ..X86 },
    Abi { name: "x86-16-far", processor: crate::short::NAME, first: 8, pushes: 8, kept: &["ESI", "EDI", "EBP"], short: true, ..X86 },
    // GCC since 3.4, as with `regparm(3)`.
    Abi { name: "x86-gcc", frame: 16, inner: &["EAX", "EDX", "ECX"], ..X86 },
    // Clang, as with `fastcall` while everything fits.
    Abi { name: "x86-clang", inner: &["ECX", "EDX"], ..X86 },
    // Watcom's own; every register is kept that isn't given something.
    Abi { name: "x86-watcom", ints: &["EAX", "EDX", "EBX", "ECX"], spares: true, kept: &["ESI", "EDI", "EBP"], ..X86 },
    SH,
    Abi { name: "sh-little", processor: "shel", ..SH },
];

/// The convention of that name, or a processor's usual one.
pub fn abi(name: &str) -> Option<&'static Abi> {
    ABIS.iter().find(|a| a.name == name).or_else(|| ABIS.iter().find(|a| a.processor == name))
}

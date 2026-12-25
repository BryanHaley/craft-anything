//! Functions a compiler calls for arithmetic its processor has no instruction for. The source has
//! only an operator there. By name, as the libraries of GCC and SGI's compilers have them.

use crate::pcode::{FloatOp, IntOp, IntSign, OpCode};

/// What a helper does, how many bytes each of its arguments has, and how many its result.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Does {
    pub op: OpCode,
    pub takes: &'static [u32],
    pub gives: u32,
    /// Gives a number that compares with zero as the two arguments compare; and whether they go
    /// into the operation the other way round.
    pub order: Option<bool>,
}

const fn does(op: OpCode, takes: &'static [u32], gives: u32) -> Option<Does> {
    Some(Does { op, takes, gives, order: None })
}

/// What the function of that name does; the underscores before it are the format's own business.
pub fn helper(name: &str) -> Option<Does> {
    use FloatOp::{Add, Divide, FloatToFloat, IntToFloat, Multiply, Subtract, Truncate};
    use IntSign::{Signed, Unsigned};
    let name = name.trim_start_matches('_');
    // The two sizes of fraction GCC has names for, and those of the PlayStation 2's library.
    for (kind, n, pair, old) in [("sf", 4, &[4, 4], "fp"), ("df", 8, &[8, 8], "dp")] {
        let Some(rest) = name.strip_suffix(&format!("{kind}3")).or_else(|| name.strip_prefix(old)) else { continue };
        let op = match rest {
            "add" => Add,
            "sub" => Subtract,
            "mul" => Multiply,
            "div" => Divide,
            _ => continue,
        };
        return does(OpCode::Float(op), pair, n);
    }
    if let Some((relation, takes)) = ["sf2", "df2"].iter().zip([&[4, 4], &[8, 8]]).find_map(|(e, t)| Some((name.strip_suffix(e)?, t))) {
        // Names of conversions end in one too.
        let known = match relation {
            "eq" => Some((FloatOp::Equal, false)),
            "ne" => Some((FloatOp::NotEqual, false)),
            "lt" => Some((FloatOp::LessThan, false)),
            "le" => Some((FloatOp::LessThanOrEqual, false)),
            "gt" => Some((FloatOp::LessThan, true)),
            "ge" => Some((FloatOp::LessThanOrEqual, true)),
            "neg" => return does(OpCode::Float(FloatOp::Negate), &takes[..1], takes[0]),
            _ => None,
        };
        if let Some((op, turned)) = known {
            return Some(Does { op: OpCode::Float(op), takes, gives: 4, order: Some(turned) });
        }
    }
    match name {
        "floatsisf" => does(OpCode::Float(IntToFloat), &[4], 4),
        "floatsidf" | "litodp" => does(OpCode::Float(IntToFloat), &[4], 8),
        "floatdisf" => does(OpCode::Float(IntToFloat), &[8], 4),
        "floatdidf" | "ll_to_d" => does(OpCode::Float(IntToFloat), &[8], 8),
        "fixsfsi" => does(OpCode::Float(Truncate), &[4], 4),
        "fixdfsi" | "dptoli" => does(OpCode::Float(Truncate), &[8], 4),
        "extendsfdf2" | "fptodp" => does(OpCode::Float(FloatToFloat), &[4], 8),
        "truncdfsf2" | "dptofp" => does(OpCode::Float(FloatToFloat), &[8], 4),
        "muldi3" | "ll_mul" => does(OpCode::Int(IntOp::Multiply), &[8, 8], 8),
        "divdi3" | "ll_div" => does(OpCode::Int(IntOp::Divide(Signed)), &[8, 8], 8),
        "udivdi3" | "ull_div" => does(OpCode::Int(IntOp::Divide(Unsigned)), &[8, 8], 8),
        "moddi3" | "ll_rem" => does(OpCode::Int(IntOp::Remainder(Signed)), &[8, 8], 8),
        "umoddi3" | "ull_rem" => does(OpCode::Int(IntOp::Remainder(Unsigned)), &[8, 8], 8),
        "ashldi3" => does(OpCode::Int(IntOp::ShiftLeft), &[8, 4], 8),
        "ashrdi3" => does(OpCode::Int(IntOp::ShiftRight(Signed)), &[8, 4], 8),
        "lshrdi3" => does(OpCode::Int(IntOp::ShiftRight(Unsigned)), &[8, 4], 8),
        "ll_lshift" => does(OpCode::Int(IntOp::ShiftLeft), &[8, 8], 8),
        "ll_rshift" => does(OpCode::Int(IntOp::ShiftRight(Signed)), &[8, 8], 8),
        "ull_rshift" => does(OpCode::Int(IntOp::ShiftRight(Unsigned)), &[8, 8], 8),
        _ => None,
    }
}

/// The C standard's functions that take a set number of whole numbers and pointers, by how many.
/// One called with an argument that was in its register already looks like it's given none.
const LIBRARY: &[&[&str]] = &[
    &["abort", "clock", "getchar", "rand", "tmpfile"],
    &[
        "abs",
        "atexit",
        "atoi",
        "atol",
        "clearerr",
        "ctime",
        "exit",
        "fclose",
        "feof",
        "ferror",
        "fflush",
        "fgetc",
        "free",
        "ftell",
        "getc",
        "getenv",
        "gets",
        "gmtime",
        "isalnum",
        "isalpha",
        "iscntrl",
        "isdigit",
        "isgraph",
        "islower",
        "isprint",
        "ispunct",
        "isspace",
        "isupper",
        "isxdigit",
        "labs",
        "localtime",
        "malloc",
        "mktime",
        "perror",
        "putchar",
        "puts",
        "remove",
        "rewind",
        "setlocale",
        "srand",
        "strerror",
        "strlen",
        "system",
        "time",
        "tmpnam",
        "tolower",
        "toupper",
    ],
    &[
        "calloc", "fopen", "fputc", "fputs", "longjmp", "putc", "raise", "realloc", "rename", "setbuf", "signal", "strcat", "strchr", "strcmp", "strcoll",
        "strcpy", "strcspn", "strpbrk", "strrchr", "strspn", "strstr", "strtok", "ungetc",
    ],
    &["fgets", "freopen", "fseek", "memchr", "memcmp", "memcpy", "memmove", "memset", "strncat", "strncmp", "strncpy", "strtol", "strtoul", "strxfrm"],
    &["fread", "fwrite", "qsort", "setvbuf", "strftime"],
];

/// How many arguments the C library's function of that name takes.
pub fn takes(name: &str) -> Option<usize> {
    let name = name.trim_start_matches('_');
    LIBRARY.iter().position(|l| l.binary_search(&name).is_ok())
}

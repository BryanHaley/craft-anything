//! Functions a compiler calls for arithmetic its processor has no instruction for. The source has
//! only an operator there. By name, as the libraries of GCC, ARM and SGI's compilers have them.

use crate::pcode::{FloatOp, IntOp, IntSign, OpCode};

/// What a helper does, how many bytes each of its arguments has, and how many its result.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Does {
    pub op: OpCode,
    pub takes: &'static [u32],
    pub gives: u32,
    /// Gives a number that compares with zero as the two arguments compare.
    pub order: bool,
    /// The same, and each of its three answers is sure: less, the same and more.
    pub whole: bool,
    /// The arguments go into the operation the other way round.
    pub turned: bool,
    /// What it leaves after its result: the remainder of a division.
    pub also: Option<OpCode>,
    /// What it takes or gives has no sign, which the operation by itself doesn't say.
    pub unsigned: bool,
    /// What an order of two whole numbers is when they're the same; one less or more otherwise.
    pub same: u8,
    /// Leaves its answer in the processor's flags, as comparing two whole numbers would.
    pub flags: bool,
    /// The number it always works with besides what it's given; none does with nothing.
    pub by: u32,
}

const fn does(op: OpCode, takes: &'static [u32], gives: u32) -> Option<Does> {
    Some(Does { op, takes, gives, order: false, whole: false, turned: false, also: None, unsigned: false, same: 0, flags: false, by: 0 })
}

/// What the function of that name does; the underscores before it are the format's own business.
pub fn helper(name: &str) -> Option<Does> {
    use FloatOp::{Add, Divide, FloatToFloat, IntToFloat, Multiply, Subtract, Truncate};
    use IntSign::{Signed, Unsigned};
    let name = name.trim_start_matches('_');
    if let Some(n) = name.strip_prefix("aeabi_") {
        return arm(n);
    }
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
            return does(OpCode::Float(op), takes, 4).map(|d| Does { order: true, turned, ..d });
        }
    }
    match name {
        "floatsisf" => does(OpCode::Float(IntToFloat), &[4], 4),
        "floatsidf" | "litodp" => does(OpCode::Float(IntToFloat), &[4], 8),
        "floatdisf" => does(OpCode::Float(IntToFloat), &[8], 4),
        "floatdidf" | "ll_to_d" | "cvt_sll_dbl" => does(OpCode::Float(IntToFloat), &[8], 8),
        "floatunsisf" => does(OpCode::Float(IntToFloat), &[4], 4).map(|d| Does { unsigned: true, ..d }),
        "floatunsidf" => does(OpCode::Float(IntToFloat), &[4], 8).map(|d| Does { unsigned: true, ..d }),
        // The PlayStation 2's library has one function for every comparison.
        "fpcmp" => does(OpCode::Float(FloatOp::LessThan), &[4, 4], 4).map(|d| Does { order: true, whole: true, ..d }),
        "dpcmp" => does(OpCode::Float(FloatOp::LessThan), &[8, 8], 4).map(|d| Does { order: true, whole: true, ..d }),
        "mulsi3" => does(OpCode::Int(IntOp::Multiply), &[4, 4], 4),
        "divsi3" => does(OpCode::Int(IntOp::Divide(Signed)), &[4, 4], 4),
        "udivsi3" => does(OpCode::Int(IntOp::Divide(Unsigned)), &[4, 4], 4),
        "modsi3" => does(OpCode::Int(IntOp::Remainder(Signed)), &[4, 4], 4),
        "umodsi3" => does(OpCode::Int(IntOp::Remainder(Unsigned)), &[4, 4], 4),
        "fixsfsi" => does(OpCode::Float(Truncate), &[4], 4),
        "fixdfsi" | "dptoli" => does(OpCode::Float(Truncate), &[8], 4),
        "fixunssfsi" => does(OpCode::Float(Truncate), &[4], 4).map(|d| Does { unsigned: true, ..d }),
        // CodeWarrior's, here and below, are only what other projects call them: they were never tried.
        "fixunsdfsi" | "cvt_fp2unsigned" => does(OpCode::Float(Truncate), &[8], 4).map(|d| Does { unsigned: true, ..d }),
        "fixsfdi" => does(OpCode::Float(Truncate), &[4], 8),
        "fixdfdi" => does(OpCode::Float(Truncate), &[8], 8),
        "fixunssfdi" => does(OpCode::Float(Truncate), &[4], 8).map(|d| Does { unsigned: true, ..d }),
        "fixunsdfdi" | "cvt_dbl_usll" => does(OpCode::Float(Truncate), &[8], 8).map(|d| Does { unsigned: true, ..d }),
        "floatundisf" => does(OpCode::Float(IntToFloat), &[8], 4).map(|d| Does { unsigned: true, ..d }),
        "floatundidf" => does(OpCode::Float(IntToFloat), &[8], 8).map(|d| Does { unsigned: true, ..d }),
        "unordsf2" => does(OpCode::Float(FloatOp::IsNaN), &[4, 4], 4),
        "unorddf2" => does(OpCode::Float(FloatOp::IsNaN), &[8, 8], 4),
        "cmpdi2" => does(OpCode::Int(IntOp::LessThan(Signed)), &[8, 8], 4).map(|d| Does { order: true, same: 1, ..d }),
        "ucmpdi2" => does(OpCode::Int(IntOp::LessThan(Unsigned)), &[8, 8], 4).map(|d| Does { order: true, same: 1, ..d }),
        "negdi2" => does(OpCode::Int(IntOp::Negate), &[8], 8),
        "extendsfdf2" | "fptodp" => does(OpCode::Float(FloatToFloat), &[4], 8),
        "truncdfsf2" | "dptofp" => does(OpCode::Float(FloatToFloat), &[8], 4),
        "muldi3" | "ll_mul" => does(OpCode::Int(IntOp::Multiply), &[8, 8], 8),
        "divdi3" | "ll_div" | "div2i" => does(OpCode::Int(IntOp::Divide(Signed)), &[8, 8], 8),
        "udivdi3" | "ull_div" | "div2u" => does(OpCode::Int(IntOp::Divide(Unsigned)), &[8, 8], 8),
        "moddi3" | "ll_rem" | "mod2i" => does(OpCode::Int(IntOp::Remainder(Signed)), &[8, 8], 8),
        "umoddi3" | "ull_rem" | "mod2u" => does(OpCode::Int(IntOp::Remainder(Unsigned)), &[8, 8], 8),
        "ashldi3" | "shl2i" => does(OpCode::Int(IntOp::ShiftLeft), &[8, 4], 8),
        "ashrdi3" | "shr2i" => does(OpCode::Int(IntOp::ShiftRight(Signed)), &[8, 4], 8),
        "lshrdi3" | "shr2u" => does(OpCode::Int(IntOp::ShiftRight(Unsigned)), &[8, 4], 8),
        "ll_lshift" => does(OpCode::Int(IntOp::ShiftLeft), &[8, 8], 8),
        "ll_rshift" => does(OpCode::Int(IntOp::ShiftRight(Signed)), &[8, 8], 8),
        "ull_rshift" => does(OpCode::Int(IntOp::ShiftRight(Unsigned)), &[8, 8], 8),
        _ => None,
    }
}

/// The same for the names in ARM's own rules.
fn arm(name: &str) -> Option<Does> {
    use IntSign::{Signed, Unsigned};
    for (kind, takes) in [("fcmp", &[4, 4]), ("dcmp", &[8, 8])] {
        let Some(relation) = name.strip_prefix(kind) else { continue };
        let (op, turned) = match relation {
            "eq" => (FloatOp::Equal, false),
            "lt" => (FloatOp::LessThan, false),
            "le" => (FloatOp::LessThanOrEqual, false),
            "gt" => (FloatOp::LessThan, true),
            "ge" => (FloatOp::LessThanOrEqual, true),
            "un" => (FloatOp::IsNaN, false),
            _ => return None,
        };
        return does(OpCode::Float(op), takes, 4).map(|d| Does { turned, ..d });
    }
    let both = |sign, takes, gives| does(OpCode::Int(IntOp::Divide(sign)), takes, gives).map(|d| Does { also: Some(OpCode::Int(IntOp::Remainder(sign))), ..d });
    helper(match name {
        "idivmod" => return both(Signed, &[4, 4], 4),
        "uidivmod" => return both(Unsigned, &[4, 4], 4),
        "ldivmod" => return both(Signed, &[8, 8], 8),
        "uldivmod" => return both(Unsigned, &[8, 8], 8),
        "frsub" => return helper("subsf3").map(|d| Does { turned: true, ..d }),
        "drsub" => return helper("subdf3").map(|d| Does { turned: true, ..d }),
        "idiv" => "divsi3",
        "uidiv" => "udivsi3",
        "lmul" => "muldi3",
        "llsl" => "ashldi3",
        "llsr" => "lshrdi3",
        "lasr" => "ashrdi3",
        "fadd" => "addsf3",
        "fsub" => "subsf3",
        "fmul" => "mulsf3",
        "fdiv" => "divsf3",
        "dadd" => "adddf3",
        "dsub" => "subdf3",
        "dmul" => "muldf3",
        "ddiv" => "divdf3",
        "i2f" => "floatsisf",
        "i2d" => "floatsidf",
        "ui2f" => "floatunsisf",
        "ui2d" => "floatunsidf",
        "f2iz" => "fixsfsi",
        "d2iz" => "fixdfsi",
        "f2uiz" => "fixunssfsi",
        "d2uiz" => "fixunsdfsi",
        "f2lz" => "fixsfdi",
        "d2lz" => "fixdfdi",
        "f2ulz" => "fixunssfdi",
        "d2ulz" => "fixunsdfdi",
        "l2f" => "floatdisf",
        "l2d" => "floatdidf",
        "ul2f" => "floatundisf",
        "ul2d" => "floatundidf",
        "lcmp" => return helper("cmpdi2").map(|d| Does { same: 0, ..d }),
        "ulcmp" => return helper("ucmpdi2").map(|d| Does { same: 0, ..d }),
        "f2d" => "extendsfdf2",
        "d2f" => "truncdfsf2",
        _ => return None,
    })
}

/// The same for the names in the library of ARM's compilers before there were rules for all.
pub fn before_rules(name: &str) -> Option<Does> {
    use IntSign::{Signed, Unsigned};
    let name = name.strip_prefix('_')?;
    // Thumb code has ways of its own in to some.
    let name = name.strip_prefix("_16").unwrap_or(name);
    let divide = |sign, n: u32| {
        let takes: &[u32] = if n == 8 { &[8, 8] } else { &[4, 4] };
        does(OpCode::Int(IntOp::Divide(sign)), takes, n).map(|d| Does { also: Some(OpCode::Int(IntOp::Remainder(sign))), ..d })
    };
    if let Some((kind, relation)) = name.split_once("cmp") {
        let takes: &[u32] = if kind == "f" { &[4, 4] } else { &[8, 8] };
        let op = match (kind, relation) {
            ("f" | "d", "eq" | "le" | "ge") => OpCode::Float(FloatOp::LessThan),
            ("ll_", "ge" | "le") => OpCode::Int(IntOp::LessThan(Signed)),
            ("ll_", "u") => OpCode::Int(IntOp::LessThan(Unsigned)),
            _ => return None,
        };
        // This one of ADS takes its first number from its second.
        let turned = (kind, relation) == ("ll_", "le");
        return does(op, takes, 4).map(|d| Does { flags: true, turned, ..d });
    }
    helper(match name {
        // What's divided comes second.
        "_rt_sdiv" => return divide(Signed, 4).map(|d| Does { turned: true, ..d }),
        "_rt_udiv" => return divide(Unsigned, 4).map(|d| Does { turned: true, ..d }),
        "_rt_sdiv10" => return divide(Signed, 4).map(|d| Does { takes: &[4], by: 10, ..d }),
        "_rt_udiv10" => return divide(Unsigned, 4).map(|d| Does { takes: &[4], by: 10, ..d }),
        "ll_sdiv" => return divide(Signed, 8),
        "ll_udiv" => return divide(Unsigned, 8),
        "ll_srdv" => return divide(Signed, 8).map(|d| Does { turned: true, ..d }),
        "ll_urdv" => return divide(Unsigned, 8).map(|d| Does { turned: true, ..d }),
        "ll_sdiv10" => return divide(Signed, 8).map(|d| Does { takes: &[8], by: 10, ..d }),
        "ll_udiv10" => return divide(Unsigned, 8).map(|d| Does { takes: &[8], by: 10, ..d }),
        "ll_mul" => "muldi3",
        "ll_shift_l" => "ashldi3",
        "ll_sshift_r" => "ashrdi3",
        "ll_ushift_r" => "lshrdi3",
        "ll_sto_f" => "floatdisf",
        "ll_uto_f" => "floatundisf",
        "ll_sto_d" => "floatdidf",
        "ll_uto_d" => "floatundidf",
        "ll_sfrom_f" => "fixsfdi",
        "ll_ufrom_f" => "fixunssfdi",
        "ll_sfrom_d" => "fixdfdi",
        "ll_ufrom_d" => "fixunsdfdi",
        "fflt" => "floatsisf",
        "ffltu" => "floatunsisf",
        "dflt" => "floatsidf",
        "dfltu" => "floatunsidf",
        "ffix" => "fixsfsi",
        "ffixu" => "fixunssfsi",
        "dfix" => "fixdfsi",
        "dfixu" => "fixunsdfsi",
        "frsb" => return arm("frsub"),
        "drsb" => return arm("drsub"),
        "frdiv" => return arm("fdiv").map(|d| Does { turned: true, ..d }),
        "drdiv" => return arm("ddiv").map(|d| Does { turned: true, ..d }),
        "fadd" | "fsub" | "fmul" | "fdiv" | "dadd" | "dsub" | "dmul" | "ddiv" | "f2d" | "d2f" => return arm(name),
        _ => return None,
    })
}

/// Whether names like these are of ARM code whose fractions of eight bytes have their upper half
/// first, whatever the order of bytes: the way before the rules that gave the others their names.
pub fn upper_first<'a>(mut names: impl Iterator<Item = &'a String>) -> bool {
    let old = |n: &String| !n.trim_start_matches('_').starts_with("aeabi_");
    names.any(|n| old(n) && helper(n).is_some_and(|d| matches!(d.op, OpCode::Float(_)) && (d.gives == 8 || d.takes.contains(&8))))
}

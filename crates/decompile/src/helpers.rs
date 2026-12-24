//! Functions a compiler calls for what its processor has no instruction for. The source has an
//! operator there, and calling them by name would be another program.

use crate::pcode::{FloatOp, IntOp, IntSign, OpCode};
use IntSign::{Signed, Unsigned};

/// What one does with its arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Does {
    One(OpCode),
    /// The same with its arguments the other way round.
    Turned(OpCode),
    /// A quotient, and the remainder after it.
    Both(IntSign),
    /// A number that's compared with zero as its arguments are with each other. The name says
    /// which comparison the source has.
    Order(&'static str),
    /// One or none; the flag when the arguments are the other way round.
    Truth(FloatOp, bool),
    /// A whole number without a sign as a fraction.
    FromUnsigned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Help {
    pub does: Does,
    /// The bytes of each argument, and of the result.
    pub takes: &'static [u32],
    pub gives: u32,
}

/// The names [`Does::Order`] has.
pub const ORDERS: [&str; 6] = ["order eq", "order ne", "order lt", "order le", "order gt", "order ge"];

/// What a helper of GCC's library, or of ARM's own rules for one, does.
pub fn known(name: &str) -> Option<Help> {
    let help = |does, takes: &'static [u32], gives| Some(Help { does, takes, gives });
    let float = |o: FloatOp| Does::One(OpCode::Float(o));
    let int = |o: IntOp| Does::One(OpCode::Int(o));
    if let Some(n) = name.strip_prefix("__aeabi_") {
        let truth = |o: &str| {
            Some(match o {
                "eq" => Does::Truth(FloatOp::Equal, false),
                "lt" => Does::Truth(FloatOp::LessThan, false),
                "le" => Does::Truth(FloatOp::LessThanOrEqual, false),
                "ge" => Does::Truth(FloatOp::LessThanOrEqual, true),
                "gt" => Does::Truth(FloatOp::LessThan, true),
                _ => return None,
            })
        };
        if let Some(o) = n.strip_prefix("dcmp") {
            return help(truth(o)?, &[8, 8], 4);
        }
        if let Some(o) = n.strip_prefix("fcmp") {
            return help(truth(o)?, &[4, 4], 4);
        }
        let n = match n {
            "idiv" => "divsi3",
            "uidiv" => "udivsi3",
            "idivmod" => return help(Does::Both(Signed), &[4, 4], 4),
            "uidivmod" => return help(Does::Both(Unsigned), &[4, 4], 4),
            "ldivmod" => return help(Does::Both(Signed), &[8, 8], 8),
            "uldivmod" => return help(Does::Both(Unsigned), &[8, 8], 8),
            "drsub" => return help(Does::Turned(OpCode::Float(FloatOp::Subtract)), &[8, 8], 8),
            "frsub" => return help(Does::Turned(OpCode::Float(FloatOp::Subtract)), &[4, 4], 4),
            "lmul" => "muldi3",
            "llsl" => "ashldi3",
            "llsr" => "lshrdi3",
            "lasr" => "ashrdi3",
            "dadd" => "adddf3",
            "dsub" => "subdf3",
            "dmul" => "muldf3",
            "ddiv" => "divdf3",
            "fadd" => "addsf3",
            "fsub" => "subsf3",
            "fmul" => "mulsf3",
            "fdiv" => "divsf3",
            "i2d" => "floatsidf",
            "i2f" => "floatsisf",
            "ui2d" => "floatunsidf",
            "ui2f" => "floatunsisf",
            "d2iz" => "fixdfsi",
            "f2iz" => "fixsfsi",
            "f2d" => "extendsfdf2",
            "d2f" => "truncdfsf2",
            _ => return None,
        };
        return known(&format!("__{n}"));
    }
    let n = name.strip_prefix("__")?;
    let arithmetic = |o: &str| {
        Some(float(match o {
            "add" => FloatOp::Add,
            "sub" => FloatOp::Subtract,
            "mul" => FloatOp::Multiply,
            "div" => FloatOp::Divide,
            _ => return None,
        }))
    };
    let order = |o: &str| ORDERS.iter().find(|x| x.ends_with(&format!(" {o}"))).copied().map(Does::Order);
    if let Some(o) = n.strip_suffix("df3") {
        return help(arithmetic(o)?, &[8, 8], 8);
    }
    if let Some(o) = n.strip_suffix("sf3") {
        return help(arithmetic(o)?, &[4, 4], 4);
    }
    match n {
        "divsi3" => help(int(IntOp::Divide(Signed)), &[4, 4], 4),
        "udivsi3" => help(int(IntOp::Divide(Unsigned)), &[4, 4], 4),
        "modsi3" => help(int(IntOp::Remainder(Signed)), &[4, 4], 4),
        "umodsi3" => help(int(IntOp::Remainder(Unsigned)), &[4, 4], 4),
        "mulsi3" => help(int(IntOp::Multiply), &[4, 4], 4),
        "divdi3" => help(int(IntOp::Divide(Signed)), &[8, 8], 8),
        "udivdi3" => help(int(IntOp::Divide(Unsigned)), &[8, 8], 8),
        "moddi3" => help(int(IntOp::Remainder(Signed)), &[8, 8], 8),
        "umoddi3" => help(int(IntOp::Remainder(Unsigned)), &[8, 8], 8),
        "muldi3" => help(int(IntOp::Multiply), &[8, 8], 8),
        "ashldi3" => help(int(IntOp::ShiftLeft), &[8, 4], 8),
        "ashrdi3" => help(int(IntOp::ShiftRight(Signed)), &[8, 4], 8),
        "lshrdi3" => help(int(IntOp::ShiftRight(Unsigned)), &[8, 4], 8),
        "negdf2" => help(float(FloatOp::Negate), &[8], 8),
        "negsf2" => help(float(FloatOp::Negate), &[4], 4),
        "floatsidf" => help(float(FloatOp::IntToFloat), &[4], 8),
        "floatsisf" => help(float(FloatOp::IntToFloat), &[4], 4),
        "floatunsidf" => help(Does::FromUnsigned, &[4], 8),
        "floatunsisf" => help(Does::FromUnsigned, &[4], 4),
        "fixdfsi" => help(float(FloatOp::Truncate), &[8], 4),
        "fixsfsi" => help(float(FloatOp::Truncate), &[4], 4),
        "extendsfdf2" => help(float(FloatOp::FloatToFloat), &[4], 8),
        "truncdfsf2" => help(float(FloatOp::FloatToFloat), &[8], 4),
        _ => match (n.strip_suffix("df2"), n.strip_suffix("sf2")) {
            (Some(o), _) => help(order(o)?, &[8, 8], 4),
            (_, Some(o)) => help(order(o)?, &[4, 4], 4),
            _ => None,
        },
    }
}

/// Whether names like these are of code whose fractions of eight bytes have their upper half
/// first, whatever the order of bytes: ARM's first way, which its later rules changed.
pub fn upper_first<'a>(processor: &str, mut names: impl Iterator<Item = &'a String>) -> bool {
    processor == "arm" && names.any(|n| known(n).is_some_and(|h| !n.starts_with("__aeabi_") && (h.gives == 8 || h.takes.contains(&8)) && matches!(h.does, Does::Order(_) | Does::FromUnsigned | Does::One(OpCode::Float(_)))))
}

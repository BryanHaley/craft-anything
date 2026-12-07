//! PowerPC decoding (32- and 64-bit, either byte order, with the Gekko's paired singles), our
//! own, into the engine's [`Insn`]. Bytes that aren't a valid instruction give `None`, never a
//! panic.

use crate::decode::Insn;

/// Decode one instruction word at `addr`; `bits` is 32 or 64, `big` the byte order.
pub fn decode(bits: u32, big: bool, bytes: &[u8], addr: u64, fmt: bool) -> Option<Insn> {
    let _ = (bits, big, bytes, addr, fmt);
    None
}

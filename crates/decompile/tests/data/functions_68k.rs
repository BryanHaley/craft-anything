//! Loops for the 68k, written by hand: the compiler's own put moves between compares and branches.
//! What its assembler has no words for is in numbers.
#![no_std]
#![feature(asm_experimental_arch)]
#[panic_handler]
fn p(_: &core::panic::PanicInfo) -> ! { loop {} }

core::arch::global_asm!(
    ".globl gcd", ".type gcd,@function", "gcd:",
    "move.l (4,%sp), %d0", "move.l (8,%sp), %d1",
    "1: cmp.l %d1, %d0", "beq 3f", "bcs 2f",
    "sub.l %d1, %d0", "bra 1b",
    "2: sub.l %d0, %d1", "bra 1b",
    "3: rts", ".size gcd, .-gcd",
    ".globl length", ".type length,@function", "length:",
    ".short 0x206f, 0x0004", ".short 0x2248",
    "4: .short 0x4a18", "bne 4b",
    "move.l %a0, %d0", "sub.l %a1, %d0", ".short 0x5380",
    "rts", ".size length, .-length",
    ".globl order", ".type order,@function", "order:",
    "movem.l %d2-%d3/%a2, -(%sp)", ".short 0x206f, 0x0010", "move.l (20,%sp), %d0",
    "moveq #1, %d1",
    "5: cmp.l %d0, %d1", "bcc 8f",
    "move.l %d1, %d2", "lsl.l #2, %d2", "lea (0,%a0,%d2), %a1", "move.l (%a1), %d3",
    "6: .short 0xb3c8", "bls 7f",
    ".short 0x2449", ".short 0xb6a2", "bge 7f",
    "move.l (%a2), (%a1)", ".short 0x224a", "bra 6b",
    "7: move.l %d3, (%a1)", ".short 0x5281", "bra 5b",
    "8: movem.l (%sp)+, %d2-%d3/%a2", "rts", ".size order, .-order",
    ".globl join", ".type join,@function", "join:",
    "movem.l %d2-%d3, -(%sp)", ".short 0x206f, 0x000c", ".short 0x226f, 0x0010", "move.l (20,%sp), %d2",
    "moveq #0, %d0", "moveq #0, %d1", "bra 10f",
    "9: move.w (%a0), %d1", ".short 0xd259", "move.w %d1, (%a0)+", "add.l %d1, %d0",
    "10: .short 0x51ca", "11: .short 9b-11b",
    "movem.l (%sp)+, %d2-%d3", "rts", ".size join, .-join",
);

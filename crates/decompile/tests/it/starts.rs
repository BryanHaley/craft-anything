//! Finding functions in linked code that has no names.

use craft_anything_decompile::any::lifter;
use craft_anything_decompile::image::{Image, Section};
use craft_anything_decompile::starts::Finder;
use std::collections::BTreeMap;

const AT: u32 = 0x0040_1000;

/// Each function's start and length in code where only the first is known, counted from the start.
fn found(processor: &str, big: bool, code: &[u8]) -> Vec<(u32, u32)> {
    let l = lifter(processor).expect("a processor");
    let size = code.len() as u32;
    let text = Section { name: ".text".into(), va: AT, size, offset: 0, raw: size, code: true, writable: false };
    let image = Image { data: code.to_vec(), base: 0x0040_0000, big, sections: vec![text], ..Image::default() };
    let all = Finder::new(&image, None, &l, &BTreeMap::new(), BTreeMap::from([(AT, 0)])).find().0;
    all.into_iter().map(|(a, end)| (a - AT, end - a)).collect()
}

fn words(all: &[u32]) -> Vec<u8> {
    all.iter().flat_map(|w| w.to_be_bytes()).collect()
}

/// A function nothing calls starts where the one before it is over.
#[test]
fn one_that_nothing_calls_is_found_on_every_processor() {
    // Two that only return, the second giving back 1; with a delay slot, a pad, or neither.
    let mips = words(&[0x03e0_0008, 0, 0x03e0_0008, 0x2402_0001]);
    let powerpc = words(&[0x4e80_0020, 0x6000_0000, 0x3860_0001, 0x4e80_0020]);
    let arm64 = [0xc0, 0x03, 0x5f, 0xd6, 0x20, 0x00, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6];
    let sh = [0x00, 0x0b, 0x00, 0x09, 0x00, 0x0b, 0xe0, 0x01];
    assert_eq!(found("mips", true, &mips), [(0, 8), (8, 8)]);
    assert_eq!(found("powerpc", true, &powerpc), [(0, 4), (8, 8)]);
    assert_eq!(found("arm64", false, &arm64), [(0, 4), (4, 8)]);
    assert_eq!(found("sh", true, &sh), [(0, 4), (4, 4)]);
}

/// A loop entered at its test, with filling that lines its body up, is all one function.
#[test]
fn a_loop_after_filling_stays_in_its_function() {
    // jmp L; lea esi, [esi+0]; B: dec eax; L: test eax, eax; jne B; ret
    let code = [0xeb, 0x04, 0x8d, 0x76, 0x00, 0x48, 0x85, 0xc0, 0x75, 0xfb, 0xc3];
    assert_eq!(found("x86", false, &code), [(0, code.len() as u32)]);
}

/// Filling that an assembler jumps over is no function, and neither are numbers kept beside code.
#[test]
fn what_lies_between_functions_is_not_one() {
    // ret; jmp over 13 nops; mov eax, 1; ret
    let mut code = vec![0xc3, 0xeb, 0x0d];
    code.resize(16, 0x90);
    code.extend([0xb8, 1, 0, 0, 0, 0xc3]);
    assert_eq!(found("x86", false, &code), [(0, 1), (16, 6)]);
    // ldr r0, [pc]; bx lr; the number; mov r0, #1; bx lr
    let arm: Vec<u8> = [0xe59f_0000u32, 0xe12f_ff1e, 0xe3a0_0007, 0xe3a0_0001, 0xe12f_ff1e].iter().flat_map(|w| w.to_le_bytes()).collect();
    let starts: Vec<u32> = found("arm", false, &arm).iter().map(|f| f.0).collect();
    assert_eq!(starts, [0, 12]);
}

/// What a compiler leaves after a call that never comes back is still that function's, and the
/// next one starts where filling lines it up.
#[test]
fn leftovers_after_the_last_call_do_not_run_on() {
    // call F; add esp, 8; filling; mov eax, 1; ret; filling; F: jmp F
    let mut code = vec![0xe8, 27, 0, 0, 0, 0x83, 0xc4, 0x08];
    code.resize(16, 0x90);
    code.extend([0xb8, 1, 0, 0, 0, 0xc3]);
    code.resize(32, 0x90);
    code.extend([0xeb, 0xfe]);
    assert_eq!(found("x86", false, &code), [(0, 8), (16, 6), (32, 2)]);
}

/// Code that starts by keeping the way back is a function of its own, also when only another's last jump goes there.
#[test]
fn where_a_last_jump_goes_starts_a_function() {
    // stmdb sp!, {r4, lr}; cmp r0, #0; ldmneia sp!, {r4, lr}; bne T; ldmia sp!, {r4, lr}; bx lr; T: stmdb sp!, {r4, lr}; ldmia sp!, {r4, lr}; bx lr
    let code: Vec<u8> = [0xe92d_4010_u32, 0xe350_0000, 0x18bd_4010, 0x1a00_0001, 0xe8bd_4010, 0xe12f_ff1e, 0xe92d_4010, 0xe8bd_4010, 0xe12f_ff1e]
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .collect();
    assert_eq!(found("arm", false, &code), [(0, 24), (24, 12)]);
}

/// ARM code may go back before it saves anything, and numbers of any size may stand before the next function.
#[test]
fn an_early_return_does_not_end_a_function_and_numbers_do_not_start_one() {
    // cmp r0, r1; moveq r0, #1; bxeq lr; mov r1, #0; push {r3, lr}; pop {r3, lr}; bx lr; a number of eight bytes; push {r4, lr}; pop {r4, lr}; bx lr
    let code =
        [0xe150_0001u32, 0x03a0_0001, 0x012f_ff1e, 0xe3a0_1000, 0xe92d_4008, 0xe8bd_4008, 0xe12f_ff1e, 0x0028_0000, 0, 0xe92d_4010, 0xe8bd_4010, 0xe12f_ff1e];
    let code: Vec<u8> = code.iter().flat_map(|w| w.to_le_bytes()).collect();
    assert_eq!(found("arm", false, &code), [(0, 28), (36, 12)]);
}

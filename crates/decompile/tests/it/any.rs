//! Small functions of several processors, written as machine code by hand, through the front end
//! that goes by P-code and a calling convention.

use craft_anything_decompile::any::{Any, lifter};
use craft_anything_decompile::image::{Image, Section};
use craft_anything_decompile::laid::{Laid, Named};
use craft_anything_decompile::language::PLAIN;

const AT: u32 = 0x0040_1000;

fn laid(processor: &'static str, big: bool, code: &[u8]) -> Laid {
    let size = code.len() as u32;
    let text = Section { name: ".text".into(), va: AT, size, offset: 0, raw: size, code: true, writable: false };
    let f = Named { at: AT, size, name: "f".into(), local: false, shared: false };
    Laid {
        image: Image { data: code.to_vec(), base: 0x0040_0000, big, sections: vec![text], ..Image::default() },
        processor,
        functions: vec![f],
        ..Laid::default()
    }
}

fn source(processor: &'static str, big: bool, code: &[u8]) -> String {
    let l = lifter(processor).expect("a processor");
    let any = Any::new(laid(processor, big, code), None, PLAIN, &l).expect("a convention");
    any.decompile(&l).remove(0).text.expect("a source")
}

/// The sum of two arguments, whatever registers they and the result are in.
#[test]
fn a_sum_is_a_sum_on_every_processor() {
    let all: [(&str, bool, &[u8]); 5] = [
        ("x64", false, &[0x8d, 0x04, 0x37, 0xc3]),
        // The addition is in the slot after the return.
        ("mips", true, &[0x03, 0xe0, 0x00, 0x08, 0x00, 0x85, 0x10, 0x21]),
        ("powerpc", true, &[0x7c, 0x63, 0x22, 0x14, 0x4e, 0x80, 0x00, 0x20]),
        ("arm64", false, &[0x00, 0x00, 0x01, 0x0b, 0xc0, 0x03, 0x5f, 0xd6]),
        ("arm", false, &[0x01, 0x00, 0x80, 0xe0, 0x1e, 0xff, 0x2f, 0xe1]),
    ];
    for (processor, big, code) in all {
        let s = source(processor, big, code);
        assert!(s.contains("return a1 + a2;") || s.contains("return a2 + a1;"), "{processor}: {s}");
    }
}

/// What's left in the result's register by work done for something else isn't given back.
#[test]
fn leftovers_are_not_a_result() {
    // mov eax, [rdi]; mov [rsi], eax; ret
    let s = source("x64", false, &[0x8b, 0x07, 0x89, 0x06, 0xc3]);
    assert!(s.contains("void sub_") && !s.contains("return"), "{s}");
}

/// Sixteen bytes at a time is a structure copied, not arithmetic.
#[test]
fn a_wide_copy_is_one_assignment() {
    // movdqu xmm0, [rsi]; movups [rdi], xmm0; ret
    let s = source("x64", false, &[0xf3, 0x0f, 0x6f, 0x06, 0x0f, 0x11, 0x07, 0xc3]);
    assert_eq!(s.matches(" = ").count(), 1, "{s}");
    assert!(s.contains("struct S16"), "{s}");
}

fn words(all: &[u32], big: bool) -> Vec<u8> {
    all.iter().flat_map(|w| if big { w.to_be_bytes() } else { w.to_le_bytes() }).collect()
}

/// ARM's instructions done under a condition and its opposite are the two sides of one `if`.
#[test]
fn one_comparison_is_one_if() {
    // cmp r0, #0; movne r0, r1; addne r0, r0, #7; moveq r0, #5; bx lr
    let s = source("arm", false, &words(&[0xe350_0000, 0x11a0_0001, 0x1280_0007, 0x03a0_0005, 0xe12f_ff1e], false));
    assert_eq!(s.matches("if (").count(), 1, "{s}");
}

/// PowerPC keeps a comparison's results in bits of a register, and a branch looks at one of them.
#[test]
fn a_bit_of_a_condition_register_is_the_comparison() {
    // cmpwi r3, 0; beq 1f; mr r3, r4; 1: blr
    let s = source("powerpc", true, &words(&[0x2c03_0000, 0x4182_0008, 0x7c83_2378, 0x4e80_0020], true));
    assert!(s.contains("a1 != 0") || s.contains("a1 == 0"), "{s}");
    assert!(!s.contains("<<") && !s.contains('&'), "{s}");
}

/// A carry and a zero looked at together are one unsigned comparison.
#[test]
fn two_flags_are_one_comparison() {
    // cmp r0, r1; bls 1f; movs r0, r1; 1: bx lr
    let s = source("thumb", false, &[0x88, 0x42, 0x00, 0xd9, 0x08, 0x00, 0x70, 0x47]);
    assert!(!s.contains("&&") && !s.contains("||"), "{s}");
    assert!(s.contains("(unsigned int)a1 > ") || s.contains("(unsigned int)a1 <= "), "{s}");
}

/// A number kept after a function's code is written as the number.
#[test]
fn a_number_among_the_code_is_a_number() {
    // ldr r0, [pc, #0]; bx lr; .word 0x12345678
    let s = source("thumb", false, &[0x00, 0x48, 0x70, 0x47, 0x78, 0x56, 0x34, 0x12]);
    assert!(s.contains("0x12345678"), "{s}");
}

/// A call's result that is only left in a register isn't given to the next call too.
#[test]
fn a_call_is_written_once() {
    // push rbx; mov rbx, rdi; call +0x100; mov rdi, rbx; call +0x100; pop rbx; ret
    let code = [0x53, 0x48, 0x89, 0xfb, 0xe8, 0, 1, 0, 0, 0x48, 0x89, 0xdf, 0xe8, 0, 1, 0, 0, 0x5b, 0xc3];
    let s = source("x64", false, &code);
    let body = s.split_once('{').map_or("", |b| b.1);
    assert_eq!(body.matches("sub_").count(), 2, "{s}");
}

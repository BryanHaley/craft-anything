//! Small functions of several processors, written as machine code by hand, through the front end
//! that goes by P-code and a calling convention.

use craft_anything_decompile::any::{Any, lifter};
use craft_anything_decompile::image::{Image, Section};
use craft_anything_decompile::laid::{Laid, Named};
use craft_anything_decompile::language::{Language, PLAIN, TO_SIX, VISUAL};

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

/// A function of 32-bit Visual C++'s, through the front end that knows it.
fn visual(code: &[u8]) -> String {
    let l = lifter("x86").expect("a processor");
    let language = Language { plus: false, names: TO_SIX, ..VISUAL };
    let any = Any::new(laid("x86", false, code), Some("x86-visual"), language, &l).expect("a convention");
    any.decompile(&l).remove(0).text.expect("a source")
}

/// Taking each case's number off what's left says `switch`, and which cases.
#[test]
fn numbers_taken_off_one_after_another_are_cases() {
    // mov eax, [esp+4]; sub eax, 5; je 1; sub eax, 2; je 2; xor eax, eax; ret; 1: mov eax, 1; ret; 2: mov eax, 2; ret
    let s = visual(&[
        0x8b, 0x44, 0x24, 0x04, 0x83, 0xe8, 0x05, 0x74, 0x08, 0x83, 0xe8, 0x02, 0x74, 0x09, 0x33, 0xc0, 0xc3, 0xb8, 1, 0, 0, 0, 0xc3, 0xb8, 2, 0, 0, 0, 0xc3,
    ]);
    assert!(s.contains("switch (a1)") && s.contains("case 5:") && s.contains("case 7:"), "{s}");
}

/// A change of a register's second byte is one of the number in it.
#[test]
fn a_byte_of_a_register_changed_changes_the_whole() {
    // mov eax, [esp+4]; or ah, 128; ret
    let s = visual(&[0x8b, 0x44, 0x24, 0x04, 0x80, 0xcc, 0x80, 0xc3]);
    assert!(s.contains("return a1 | 32768;"), "{s}");
}

/// Where nothing was optimised, each store to a variable is a statement, and the variable has a
/// name that gets it its place.
#[test]
fn a_variable_kept_in_the_frame_is_one() {
    // push ebp; mov ebp, esp; push ecx; mov eax, [ebp+8]; mov [ebp-4], eax; mov ecx, [ebp-4];
    // add ecx, 1; mov [ebp-4], ecx; mov eax, [ebp-4]; mov esp, ebp; pop ebp; ret
    let s = visual(&[
        0x55, 0x8b, 0xec, 0x51, 0x8b, 0x45, 0x08, 0x89, 0x45, 0xfc, 0x8b, 0x4d, 0xfc, 0x83, 0xc1, 0x01, 0x89, 0x4d, 0xfc, 0x8b, 0x45, 0xfc, 0x8b, 0xe5, 0x5d,
        0xc3,
    ]);
    let name = format!("v{}", TO_SIX[0]);
    assert!(s.contains(&format!("{name} = a1;")) && s.contains(&format!("{name} = {name} + 1;")) && s.contains(&format!("return {name};")), "{s}");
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

/// A division done with a multiplication is a division again.
#[test]
fn a_multiplication_that_divides_is_a_division() {
    // mov ecx, [esp+4]; mov eax, 0x66666667; imul ecx; sar edx, 2; mov eax, edx; shr eax, 31; add eax, edx; ret
    let s = visual(&[
        0x8b, 0x4c, 0x24, 0x04, 0xb8, 0x67, 0x66, 0x66, 0x66, 0xf7, 0xe9, 0xc1, 0xfa, 0x02, 0x8b, 0xc2, 0xc1, 0xe8, 0x1f, 0x03, 0xc2, 0xc3,
    ]);
    assert!(s.contains("return a1 / 10;"), "{s}");
}

/// The loop later versions write for `strlen` is the call.
#[test]
fn a_loop_to_the_zero_is_a_length() {
    // mov eax, [esp+4]; lea edx, [eax+1]; 1: mov cl, [eax]; inc eax; test cl, cl; jne 1; sub eax, edx; ret
    let s = visual(&[0x8b, 0x44, 0x24, 0x04, 0x8d, 0x50, 0x01, 0x8a, 0x08, 0x40, 0x84, 0xc9, 0x75, 0xf9, 0x2b, 0xc2, 0xc3]);
    assert!(s.contains("return strlen(") && !s.contains("while"), "{s}");
}

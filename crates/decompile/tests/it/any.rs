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

/// What's pushed for a call each time round a loop is its arguments.
#[test]
fn a_loop_keeps_the_stack_where_it_was() {
    // push ebx; mov ebx, [esp+8]; L: push ebx; call ebx; add esp, 4; dec ebx; jne L; pop ebx; ret
    let s = source("x86", false, &[0x53, 0x8b, 0x5c, 0x24, 0x08, 0x53, 0xff, 0xd3, 0x83, 0xc4, 0x04, 0x4b, 0x75, 0xf7, 0x5b, 0xc3]);
    assert!(s.contains("(*)(int)") && !s.contains("(int *)0"), "{s}");
}

/// The flags an x87 comparison leaves are one comparison in the source, with no question of
/// whether both are numbers.
#[test]
fn flags_of_fractions_are_a_comparison() {
    // fld [esp+8]; fld [esp+4]; fucomip st, st(1); fstp st(0); seta al; movzx eax, al; ret
    let s = source("x86", false, &[0xd9, 0x44, 0x24, 0x08, 0xd9, 0x44, 0x24, 0x04, 0xdf, 0xe9, 0xdd, 0xd8, 0x0f, 0x97, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3]);
    assert!(s.contains("a1 > a2") || s.contains("a2 < a1"), "{s}");
}

/// A function that learns where its code is only does so to find its data.
#[test]
fn where_the_code_is_says_nothing() {
    // call L; L: pop ecx; mov eax, [esp+4]; ret
    let s = source("x86", false, &[0xe8, 0, 0, 0, 0, 0x59, 0x8b, 0x44, 0x24, 0x04, 0xc3]);
    assert!(s.contains("return a1;") && !s.contains("sub_00401005"), "{s}");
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

fn signs(code: &[u8]) -> craft_anything_decompile::signs::Signs {
    let l = lifter("x86").expect("a processor");
    Any::new(laid("x86", false, code), None, PLAIN, &l).expect("a convention").signs(AT, &l)
}

/// A jump hidden as a return is read as the jump it is, and said to have been hidden.
#[test]
fn a_hidden_jump_is_a_jump() {
    // push 0x401007; ret; int 0x99; mov eax, 5; ret
    let code = [0x68, 0x08, 0x10, 0x40, 0x00, 0xc3, 0xcd, 0x99, 0xb8, 5, 0, 0, 0, 0xc3];
    assert!(source("x86", false, &code).contains("return 5;"));
    assert!(!signs(&code).shield.is_empty());
}

/// A plain function shows no signs of anything.
#[test]
fn a_plain_function_has_no_signs() {
    // mov eax, [esp+4]; imul eax, eax, 7; test eax, eax; jne +2; dec eax; nop; ret
    let s = signs(&[0x8b, 0x44, 0x24, 4, 0x6b, 0xc0, 7, 0x85, 0xc0, 0x75, 2, 0x48, 0x90, 0xc3]);
    assert!(s.shield.is_empty() && s.hand.is_empty() && s.watch.is_empty(), "{s:?}");
}

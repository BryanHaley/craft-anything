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

/// Fractions come and go in registers wider than they are.
#[test]
fn a_sum_of_fractions_is_one() {
    // addsd xmm0, xmm1; ret
    let s = source("x64", false, &[0xf2, 0x0f, 0x58, 0xc1, 0xc3]);
    assert!(s.contains("double sub_00401000(double a1, double a2)") && s.contains("return a1 + a2;"), "{s}");
}

/// A multiplication and a shift that divide are a division, and what's left of one is that.
#[test]
fn divisions_by_a_constant_are_found() {
    // mov eax, edi; mov edx, 0xcccccccd; imul rax, rdx; shr rax, 35; ret
    let s = source("x64", false, &[0x89, 0xf8, 0xba, 0xcd, 0xcc, 0xcc, 0xcc, 0x48, 0x0f, 0xaf, 0xc2, 0x48, 0xc1, 0xe8, 0x23, 0xc3]);
    assert!(s.contains("/ 10") && s.contains("unsigned"), "{s}");
    let seven: &[u8] = &[
        0x48, 0x63, 0xc7, 0x89, 0xfa, 0x48, 0x69, 0xc0, 0x93, 0x24, 0x49, 0x92, 0xc1, 0xfa, 0x1f, 0x48, 0xc1, 0xe8, 0x20, 0x01, 0xf8, 0xc1, 0xf8, 0x02, 0x29,
        0xd0, 0x8d, 0x14, 0xc5, 0, 0, 0, 0, 0x29, 0xc2, 0x89, 0xf8, 0x29, 0xd0, 0xc3,
    ];
    let s = source("x64", false, seven);
    assert!(s.contains("a1 % 7"), "{s}");
}

/// An address that goes up to where the last one ends stands for a counter.
#[test]
fn a_loop_has_its_counter_back() {
    let sum: &[u8] = &[
        0x85, 0xf6, 0x7e, 0x1c, 0x48, 0x63, 0xf6, 0x31, 0xc0, 0x48, 0x8d, 0x0c, 0x37, 0x0f, 0x1f, 0x00, 0x0f, 0xbe, 0x17, 0x48, 0x83, 0xc7, 0x01, 0x01, 0xd0,
        0x48, 0x39, 0xcf, 0x75, 0xf2, 0xc3, 0x90, 0x31, 0xc0, 0xc3,
    ];
    let s = source("x64", false, sum);
    assert!(s.contains("< a2)") && !s.contains("do {") && !s.contains("if ("), "{s}");
}

/// A jump to another function under a condition is a call of it, not the end.
#[test]
fn a_jump_away_under_a_condition_is_a_call() {
    // test edi, edi; je 0x402000; mov eax, 1; ret
    let s = source("x64", false, &[0x85, 0xff, 0x0f, 0x84, 0xf8, 0x0f, 0, 0, 0xb8, 1, 0, 0, 0, 0xc3]);
    assert!(s.contains("sub_00402000(") && s.contains("return 1;"), "{s}");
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

/// A block that tests a number and comes back to itself is a loop, not a `switch` to be followed
/// round and round.
#[test]
fn a_test_that_goes_back_to_itself_ends() {
    // sub edi, 1; cmp edi, 5; jne back; ret
    let s = source("x64", false, &[0x83, 0xef, 0x01, 0x83, 0xff, 0x05, 0x75, 0xf8, 0xc3]);
    assert!(s.contains("sub_00401000(") && !s.contains("switch"), "{s}");
}

/// Addresses read through one another many times over are each written once.
#[test]
fn a_long_way_through_addresses_is_written_once() {
    // mov rdi, [rdi+8], over and over; mov rax, rdi; ret
    let mut code = [0x48, 0x8b, 0x7f, 0x08].repeat(40);
    code.extend([0x48, 0x89, 0xf8, 0xc3]);
    let s = source("x64", false, &code);
    assert_eq!(s.matches("return").count(), 1, "{s}");
}

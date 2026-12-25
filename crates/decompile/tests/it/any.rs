//! Small functions of several processors, written as machine code by hand, through the front end
//! that goes by P-code and a calling convention.

use craft_anything_decompile::any::{Any, lifter};
use craft_anything_decompile::image::{Image, Section};
use craft_anything_decompile::laid::{Laid, Named};
use craft_anything_decompile::language::{Habits, Language, PLAIN, TO_SIX, VISUAL};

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
fn visual_as(code: &[u8], kept: bool) -> String {
    let l = lifter("x86").expect("a processor");
    let habits = Habits { names: TO_SIX, plain: kept, ..VISUAL.habits };
    let language = Language { plus: false, habits, ..VISUAL };
    let any = Any::new(laid("x86", false, code), Some("x86-visual"), language, &l).expect("a convention");
    any.decompile(&l).remove(0).text.expect("a source")
}

fn visual(code: &[u8]) -> String {
    visual_as(code, false)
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

/// Where each number is looked for as it is, they were conditions.
#[test]
fn numbers_looked_for_as_they_are_are_conditions() {
    // mov eax, [esp+4]; cmp eax, 5; je 1; cmp eax, 7; je 2; xor eax, eax; ret; 1: mov eax, 1; ret; 2: mov eax, 2; ret
    let s = visual(&[
        0x8b, 0x44, 0x24, 0x04, 0x83, 0xf8, 0x05, 0x74, 0x08, 0x83, 0xf8, 0x07, 0x74, 0x09, 0x33, 0xc0, 0xc3, 0xb8, 1, 0, 0, 0, 0xc3, 0xb8, 2, 0, 0, 0, 0xc3,
    ]);
    assert!(!s.contains("switch"), "{s}");
}

/// A register changed only where something holds is one variable, changed under a condition.
#[test]
fn a_conditional_move_changes_a_variable() {
    // mov eax, [esp+4]; mov ecx, 32; cmp eax, ecx; cmovb eax, ecx; mov edx, [esp+8]; mov [edx], eax; ret
    let s = visual(&[0x8b, 0x44, 0x24, 0x04, 0xb9, 32, 0, 0, 0, 0x3b, 0xc1, 0x0f, 0x42, 0xc1, 0x8b, 0x54, 0x24, 0x08, 0x89, 0x02, 0x89, 0x42, 0x04, 0xc3]);
    assert!(s.contains("a1 = 32;") && !s.contains('?'), "{s}");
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
    let s = visual_as(
        &[
            0x55, 0x8b, 0xec, 0x51, 0x8b, 0x45, 0x08, 0x89, 0x45, 0xfc, 0x8b, 0x4d, 0xfc, 0x83, 0xc1, 0x01, 0x89, 0x4d, 0xfc, 0x8b, 0x45, 0xfc, 0x8b, 0xe5,
            0x5d, 0xc3,
        ],
        true,
    );
    let name = format!("v{}", TO_SIX[0]);
    assert!(s.contains(&format!("{name} = a1;")) && s.contains(&format!("{name} = {name} + 1;")) && s.contains(&format!("return {name};")), "{s}");
}

/// What's pushed for a call each time round a loop is its arguments.
#[test]
fn a_loop_keeps_the_stack_where_it_was() {
    // push ebx; mov ebx, [esp+8]; L: push ebx; call ebx; add esp, 4; dec ebx; jne L; pop ebx; ret
    let s = source("x86", false, &[0x53, 0x8b, 0x5c, 0x24, 0x08, 0x53, 0xff, 0xd3, 0x83, 0xc4, 0x04, 0x4b, 0x75, 0xf7, 0x5b, 0xc3]);
    assert!(s.contains("(*)(int)") && !s.contains("(int *)0"), "{s}");
}

/// A pointer that starts where a loop's counter says and goes along with it is a place in an array.
#[test]
fn a_pointer_beside_a_counter_is_an_index() {
    // mov ecx, [esp+4]; mov eax, [esp+8]; dec eax; js E; lea edx, [ecx+eax*4];
    // L: cmp dword [edx], -1; je R; sub edx, 4; dec eax; jns L; E: xor eax, eax; R: ret
    let s = source(
        "x86",
        false,
        &[
            0x8b, 0x4c, 0x24, 0x04, 0x8b, 0x44, 0x24, 0x08, 0x48, 0x78, 0x0e, 0x8d, 0x14, 0x81, 0x83, 0x3a, 0xff, 0x74, 0x08, 0x83, 0xea, 0x04, 0x48, 0x79,
            0xf5, 0x33, 0xc0, 0xc3,
        ],
    );
    assert!(s.contains("for (") && s.contains(" * 4") && !s.contains(" - 4"), "{s}");
}

/// What's read before it's needed was put in a variable; what's read just then may be read twice.
#[test]
fn memory_read_early_is_kept() {
    let l = lifter("x86").expect("a processor");
    let language = Language { habits: Habits { rereads: true, ..Habits::default() }, ..PLAIN };
    let sets = |code: &[u8]| {
        let any = Any::new(laid("x86", false, code), None, language, &l).expect("a convention");
        any.decompile(&l).remove(0).text.expect("a source").matches(" = ").count()
    };
    // mov ecx, [esp+4]; mov edx, [ecx+28]; xor eax, eax; and what looks at edx twice
    let (load, clear) = ([0x8b, 0x51, 0x1c], [0x33, 0xc0]);
    let rest = [0x83, 0x7a, 0x04, 0x05, 0x75, 0x07, 0x83, 0x7a, 0x40, 0x00, 0x0f, 0x94, 0xc0, 0xc3];
    let early = [&[0x8b, 0x4c, 0x24, 0x04][..], &load, &clear, &rest].concat();
    let late = [&[0x8b, 0x4c, 0x24, 0x04][..], &clear, &load, &rest].concat();
    assert!(sets(&early) > sets(&late));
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

fn mips(words: &[u32]) -> String {
    let l = lifter("mips").expect("a processor");
    let code = words.iter().flat_map(|w| w.to_be_bytes()).collect::<Vec<u8>>();
    let any = Any::new(laid("mips", true, &code), None, PLAIN, &l).expect("a convention");
    any.decompile(&l).remove(0).text.expect("a source")
}

const RETURN: u32 = 0x03e0_0008;

/// The traps around a division are the compiler's own, not something the source does.
#[test]
fn a_checked_division_is_a_division() {
    // div a0, a1; bne a1, zero, over the break; nop; break 7; mflo v0; jr ra; nop
    let s = mips(&[0x0085_001a, 0x14a0_0002, 0, 0x0007_000d, 0x0000_1012, RETURN, 0]);
    assert!(s.contains("return a1 / a2;") && !s.contains("if"), "{s}");
}

/// Two ways to one `jr ra`, each with its own number in the result's register, are two returns.
#[test]
fn each_way_to_the_end_returns() {
    // beq a0, zero, L; nop; b end; li v0, 5; L: li v0, 7; end: jr ra; nop
    let s = mips(&[0x1080_0003, 0, 0x1000_0002, 0x2402_0005, 0x2402_0007, RETURN, 0]);
    assert!(s.contains("return 5;") && s.contains("return 7;"), "{s}");
}

/// Words loaded together and then stored together are a structure; one after another they're not.
#[test]
fn words_copied_together_are_a_structure() {
    let (load, store) = ([0x8ca2_0000, 0x8ca3_0004, 0x8ca6_0008], [0xac82_0000, 0xac83_0004, 0xac86_0008]);
    let together = mips(&[load[0], load[1], load[2], store[0], store[1], RETURN, store[2]]);
    assert!(together.contains("struct S12"), "{together}");
    let apart = mips(&[load[0], store[0], load[1], store[1], load[2], RETURN, store[2]]);
    assert!(!apart.contains("struct S"), "{apart}");
}

/// A loop whose jump back takes its first instruction along reads memory in one place.
#[test]
fn a_jump_that_does_its_targets_first_instruction_goes_there() {
    // move v0, zero; L: lw v1, 0(a0); addiu a0, a0, 4; addu v0, v0, v1; bnel v1, zero, L + 4; lw v1, 0(a0); jr ra; nop
    let s = mips(&[0x0000_1021, 0x8c83_0000, 0x2484_0004, 0x0043_1021, 0x5460_fffd, 0x8c83_0000, RETURN, 0]);
    let plain = mips(&[0x0000_1021, 0x8c83_0000, 0x2484_0004, 0x0043_1021, 0x1460_fffc, 0, RETURN, 0]);
    assert_eq!(s, plain);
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
    let s = visual(&[0x8b, 0x4c, 0x24, 0x04, 0xb8, 0x67, 0x66, 0x66, 0x66, 0xf7, 0xe9, 0xc1, 0xfa, 0x02, 0x8b, 0xc2, 0xc1, 0xe8, 0x1f, 0x03, 0xc2, 0xc3]);
    assert!(s.contains("return a1 / 10;"), "{s}");
}

/// Memory compared in words and then the bytes left is one `memcmp` of the whole length.
#[test]
fn words_and_the_bytes_left_are_one_comparison() {
    // push esi; push edi; mov ecx, [esp+20]; mov esi, [esp+12]; mov edi, [esp+16]; mov edx, ecx; shr ecx, 2;
    // repe cmpsd; jne 1; mov ecx, edx; and ecx, 3; repe cmpsb; jne 1; mov eax, 1; pop edi; pop esi; ret; 1: xor eax, eax; pop edi; pop esi; ret
    let s = visual(&[
        0x56, 0x57, 0x8b, 0x4c, 0x24, 0x14, 0x8b, 0x74, 0x24, 0x0c, 0x8b, 0x7c, 0x24, 0x10, 0x8b, 0xd1, 0xc1, 0xe9, 0x02, 0xf3, 0xa7, 0x75, 0x11, 0x8b, 0xca,
        0x83, 0xe1, 0x03, 0xf3, 0xa6, 0x75, 0x08, 0xb8, 1, 0, 0, 0, 0x5f, 0x5e, 0xc3, 0x33, 0xc0, 0x5f, 0x5e, 0xc3,
    ]);
    assert!(s.matches("memcmp((").count() == 1 && s.contains(", a3)"), "{s}");
}

/// The loop later versions write for `strlen` is the call.
#[test]
fn a_loop_to_the_zero_is_a_length() {
    // mov eax, [esp+4]; lea edx, [eax+1]; 1: mov cl, [eax]; inc eax; test cl, cl; jne 1; sub eax, edx; ret
    let s = visual(&[0x8b, 0x44, 0x24, 0x04, 0x8d, 0x50, 0x01, 0x8a, 0x08, 0x40, 0x84, 0xc9, 0x75, 0xf9, 0x2b, 0xc2, 0xc3]);
    assert!(s.contains("return strlen(") && !s.contains("while"), "{s}");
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

/// So does one that's looked at after the ways that made it meet again.
#[test]
fn a_kept_comparison_is_made_where_it_is_looked_at() {
    // cmpwi cr6, r3, 0; bge cr6, 1f; add r3, r3, r4; cmpwi cr6, r3, 0; 1: stw r3, 0(r5); blt cr6, 2f; li r3, 7; blr; 2: li r3, 9; blr
    let code = [0x2f03_0000, 0x4098_000c, 0x7c63_2214, 0x2f03_0000, 0x9065_0000, 0x4198_000c, 0x3860_0007, 0x4e80_0020, 0x3860_0009, 0x4e80_0020];
    let s = source("powerpc", true, &words(&code, true));
    assert!(!s.contains("<<") && !s.contains(">>"), "{s}");
}

/// A carry and a zero looked at together are one unsigned comparison.
#[test]
fn two_flags_are_one_comparison() {
    // cmp r0, r1; bls 1f; movs r0, r1; 1: bx lr
    let s = source("thumb", false, &[0x88, 0x42, 0x00, 0xd9, 0x08, 0x00, 0x70, 0x47]);
    assert!(!s.contains("&&") && !s.contains("||"), "{s}");
    assert!(s.contains("unsigned int") && (s.contains("a1 > ") || s.contains("a1 <= ")), "{s}");
}

/// A number kept after a function's code is written as the number.
#[test]
fn a_number_among_the_code_is_a_number() {
    // ldr r0, [pc, #0]; bx lr; .word 0x12345678
    let s = source("thumb", false, &[0x00, 0x48, 0x70, 0x47, 0x78, 0x56, 0x34, 0x12]);
    assert!(s.contains("0x12345678"), "{s}");
}

fn words(all: &[u32], big: bool) -> Vec<u8> {
    all.iter().flat_map(|w| if big { w.to_be_bytes() } else { w.to_le_bytes() }).collect()
}

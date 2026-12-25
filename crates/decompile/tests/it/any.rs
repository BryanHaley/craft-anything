//! Small functions of several processors, written as machine code by hand, through the front end
//! that goes by P-code and a calling convention.

use craft_anything_decompile::any::{Any, lifter};
use craft_anything_decompile::image::{Image, Section};
use craft_anything_decompile::laid::{Laid, Named};
use craft_anything_decompile::language::{Habits, Language, PLAIN, Places};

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
    with(words, Habits::default())
}

fn with(words: &[u32], habits: Habits) -> String {
    let l = lifter("mips").expect("a processor");
    let language = Language { habits, ..PLAIN };
    let code = words.iter().flat_map(|w| w.to_be_bytes()).collect::<Vec<u8>>();
    let any = Any::new(laid("mips", true, &code), None, language, &l).expect("a convention");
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

/// A loop that counts bytes up to so many times four is one that counts to so many.
#[test]
fn a_counter_the_compiler_scaled_counts_by_one() {
    // blez a1, end; move v0, zero; sll v1, a1, 2; L: addu t6, a0, v0; addiu v0, v0, 4; slt at, v0, v1; bne at, zero, L; sw zero, 0(t6); end: jr ra; nop
    let s = mips(&[0x18a0_0007, 0x0000_1021, 0x0005_1880, 0x0082_7021, 0x2442_0004, 0x0043_082a, 0x1420_fffc, 0xadc0_0000, RETURN, 0]);
    assert!(s.contains("< a2") && !s.contains("a2 * 4"), "{s}");
}

/// A counter cut to a byte each time it's counted on is a byte in the source.
#[test]
fn a_counter_cut_to_a_byte_is_one() {
    // move v0, zero; L: addu t6, a0, v0; addiu v0, v0, 1; andi v0, v0, 255; bne v0, a1, L; sb zero, 0(t6); jr ra; nop
    let code = [0x0000_1021, 0x0082_7021, 0x2442_0001, 0x3042_00ff, 0x1445_fffc, 0xa1c0_0000, RETURN, 0];
    let s = with(&code, Habits { places: Places::Up, ..Habits::default() });
    assert!(s.contains("unsigned char c") && !s.contains("& 255"), "{s}");
}

/// An argument that's only handed on to a function that takes a fraction is one.
#[test]
fn a_fraction_handed_on_is_a_fraction() {
    // addiu sp, sp, -24; sw ra, 20(sp); jal +0x1c; nop; lw ra, 20(sp); jr ra; addiu sp, sp, 24; then: jr ra; add.s f0, f12, f14
    let code = [0x27bd_ffe8, 0xafbf_0014, 0x0c10_0407, 0, 0x8fbf_0014, RETURN, 0x27bd_0018, RETURN, 0x460e_6000];
    let bytes = code.iter().flat_map(|w: &u32| w.to_be_bytes()).collect::<Vec<u8>>();
    let mut l = laid("mips", true, &bytes);
    l.functions[0].size = 0x1c;
    l.functions.push(Named { at: AT + 0x1c, size: 8, name: "g".into(), local: false, shared: false });
    let lift = lifter("mips").expect("a processor");
    let s = Any::new(l, None, PLAIN, &lift).expect("a convention").decompile(&lift).remove(0).text.expect("a source");
    assert!(s.contains("float a1, float a2"), "{s}");
}

/// A test that goes round a way out of its own, and one before it that goes to the same elsewhere, are
/// one condition.
#[test]
fn two_tests_for_one_way_out_are_one_condition() {
    // bltz a0, R; nop; bgez a1, C; nop; j E; li v0, 1; C: sw a0, 0(a2); R: li v0, 1; E: jr ra; nop
    let code = [0x0480_0006, 0, 0x04a1_0003, 0, 0x0810_0408, 0x2402_0001, 0xacc4_0000, 0x2402_0001, RETURN, 0];
    let s = with(&code, Habits { tails: true, ..Habits::default() });
    assert!(s.contains("||") && s.matches("return 1;").count() == 2, "{s}");
}

/// A number of two words that comes in two registers and is looked at in memory is one argument.
#[test]
fn an_argument_of_two_words_in_memory_is_one() {
    // addiu sp, sp, -24; sw ra, 20(sp); sw a2, 32(sp); sw a3, 36(sp); move t9, a0; jalr t9; addiu a0, sp, 32;
    // lw ra, 20(sp); ldc1 f0, 32(sp); jr ra; addiu sp, sp, 24
    let code = [0x27bd_ffe8, 0xafbf_0014, 0xafa6_0020, 0xafa7_0024, 0x0080_c821, 0x0320_f809, 0x27a4_0020, 0x8fbf_0014, 0xd7a0_0020, RETURN, 0x27bd_0018];
    let s = mips(&code);
    assert!(s.contains("double a2)") && s.contains("return a2;"), "{s}");
}

/// An object in the format MIPS systems had before ELF is read as one in ELF.
#[test]
fn an_older_object_is_read() {
    let mut b: Vec<u8> = Vec::new();
    let words = |b: &mut Vec<u8>, l: &[u32]| l.iter().for_each(|w| b.extend(w.to_be_bytes()));
    // The file's head, an empty one for a program, and one section.
    words(&mut b, &[0x0160_0001, 0, 124, 96, 0x0038_0000]);
    b.resize(76, 0);
    b.extend(b".text\0\0\0");
    words(&mut b, &[0, 0, 8, 116, 0, 0, 0, 0x20, RETURN, 0x0085_1021]);
    // Where the names and the one symbol are, and those.
    let mut table = [0u32; 24];
    (table[0], table[16], table[17], table[22], table[23]) = (0x7009_0000, 2, 236, 1, 220);
    words(&mut b, &table);
    words(&mut b, &[0, 0, 0, 0x1820_0000]);
    b.extend(b"f\0");
    let l = craft_anything_decompile::laid::read(&b).expect("an object").remove(0);
    assert_eq!((l.processor, l.functions[0].name.as_str()), ("mips", "f"));
    // One that's cut short is refused.
    assert!((0..230).all(|n| craft_anything_decompile::laid::read(&b[..n]).is_err()));
}

/// Names of the functions a compiler calls for fractions end alike whether they compare or convert.
#[test]
fn a_conversion_is_no_comparison() {
    use craft_anything_decompile::helpers::helper;
    let does = |n: &str| helper(n).map(|d| (d.order, d.gives));
    assert_eq!(does("__extendsfdf2"), Some((false, 8)));
    assert_eq!(does("__truncdfsf2"), Some((false, 4)));
    assert!(does("__ltdf2").is_some_and(|d| d.0));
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

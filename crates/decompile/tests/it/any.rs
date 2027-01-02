//! Small functions of several processors, written as machine code by hand, through the front end
//! that goes by P-code and a calling convention.

use craft_anything_decompile::any::{Any, lifter};
use craft_anything_decompile::image::{Image, Section};
use craft_anything_decompile::laid::{Laid, Named};
use craft_anything_decompile::language::{Habits, Language, PLAIN, Places, TO_SIX, VISUAL};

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
    with(words, Habits::default())
}

/// With functions that are in another file.
fn calling(missing: &[u32], words: &[u32]) -> String {
    let l = lifter("mips").expect("a processor");
    let mut file = laid("mips", true, &words.iter().flat_map(|w| w.to_be_bytes()).collect::<Vec<u8>>());
    file.missing = missing.iter().map(|a| (*a, format!("sub_{a:08x}"))).collect();
    let mut all = Any::new(file, None, PLAIN, &l).expect("a convention").decompile(&l);
    all.remove(0).text.expect("a source")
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
    assert!(s.contains("(int a1, double a2)"), "{s}");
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

/// An argument put back into its register for a call, after ways with other calls met, is passed.
#[test]
fn an_argument_put_back_is_passed() {
    // addiu sp, sp, -24; sw ra, 20(sp); sw s0, 16(sp); beq a0, zero, L; move s0, a0; jal +0x100; li a0, 1;
    // L: jal +0x100; move a0, s0; lw ra, 20(sp); lw s0, 16(sp); jr ra; addiu sp, sp, 24
    let code = [
        0x27bd_ffe8,
        0xafbf_0014,
        0xafb0_0010,
        0x1080_0003,
        0x0080_8021,
        0x0c10_0440,
        0x2404_0001,
        0x0c10_0440,
        0x0200_2021,
        0x8fbf_0014,
        0x8fb0_0010,
        RETURN,
        0x27bd_0018,
    ];
    let s = mips(&code);
    assert!(s.contains("(1);") && s.contains("(a1);"), "{s}");
}

/// A register copied from one that memory was read into is what's left of reading it twice.
#[test]
fn a_copied_read_was_a_second_one() {
    // lw v0, 0(a0); beq v0, zero, E; move v1, v0; sw v1, 4(a0); E: jr ra; nop
    let code = [0x8c82_0000, 0x1040_0002, 0x0040_1821, 0xac83_0004, RETURN, 0];
    let s = with(&code, Habits { again: true, ..Habits::default() });
    assert_eq!(s.matches("->field_0").count(), 2, "{s}");
}

/// A compiler that moves a number from one side of a sum to the other had it on the other.
#[test]
fn a_number_goes_back_to_its_side() {
    // addiu v0, a1, 5; jr ra; addu v0, a0, v0
    let s = with(&[0x24a2_0005, RETURN, 0x0082_1021], Habits { regroups: true, ..Habits::default() });
    assert!(s.contains("a1 + 5"), "{s}");
}

/// Code behind a call that nothing else gets to says that the compiler took the call to come back.
#[test]
fn a_call_comes_back_when_code_is_behind_it() {
    // addiu sp, sp, -24; sw ra, 20(sp); jal +0x20; nop; li v0, 2; lw ra, 20(sp); jr ra; addiu sp, sp, 24; then: b itself; nop
    let code = [0x27bd_ffe8, 0xafbf_0014, 0x0c10_0408, 0, 0x2402_0002, 0x8fbf_0014, RETURN, 0x27bd_0018, 0x1000_ffff, 0];
    let bytes = code.iter().flat_map(|w: &u32| w.to_be_bytes()).collect::<Vec<u8>>();
    let mut l = laid("mips", true, &bytes);
    l.functions[0].size = 0x20;
    l.functions.push(Named { at: AT + 0x20, size: 8, name: "g".into(), local: false, shared: false });
    let lift = lifter("mips").expect("a processor");
    let s = Any::new(l, None, PLAIN, &lift).expect("a convention").decompile(&lift).remove(0).text.expect("a source");
    assert!(s.contains("return 2;"), "{s}");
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

/// A structure's member that's called is declared as the function it is; one that's given something
/// too stays a number.
#[test]
fn a_member_that_is_called_is_a_function() {
    // push esi; mov esi, [esp+8]; mov eax, [esi+4]; push eax; call [esi+8]; push 3; call [esi+12]; add esp, 8; pop esi; ret
    let code = [0x56, 0x8b, 0x74, 0x24, 8, 0x8b, 0x46, 4, 0x50, 0xff, 0x56, 8, 0x6a, 3, 0xff, 0x56, 12, 0x83, 0xc4, 8, 0x5e, 0xc3];
    let s = visual(&code);
    assert!(s.contains("(*field_8)(int)") && s.contains("->field_8(") && s.contains("->field_c(3)") && !s.contains("(*)("), "{s}");
    // mov dword [esi+8], 0 after the calls
    let put = [&code[..20], &[0xc7, 0x46, 8, 0, 0, 0, 0], &code[20..]].concat();
    let s = visual(&put);
    assert!(!s.contains("(*field_8)") && s.contains("(*field_c)(int)"), "{s}");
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

/// Fractions come and go in registers wider than they are.
#[test]
fn a_sum_of_fractions_is_one() {
    // addsd xmm0, xmm1; ret
    let s = source("x64", false, &[0xf2, 0x0f, 0x58, 0xc1, 0xc3]);
    assert!(s.contains("double sub_00401000(double a1, double a2)") && s.contains("return a1 + a2;"), "{s}");
}

/// One whose bits are taken apart is still given as a fraction.
#[test]
fn a_fraction_taken_apart_is_one() {
    // movq rdx, xmm0; shr rdx, 32; movq rax, xmm0; add eax, edx; ret
    let s = source("x64", false, &[0x66, 0x48, 0x0f, 0x7e, 0xc2, 0x48, 0xc1, 0xea, 0x20, 0x66, 0x48, 0x0f, 0x7e, 0xc0, 0x01, 0xd0, 0xc3]);
    assert!(s.contains("(double a1)") && s.contains("&a1"), "{s}");
}

/// Two values that change places need one more.
#[test]
fn values_that_change_places_keep_one() {
    // 1: lea eax, [rdi+rsi*2]; xchg edi, esi; sub edx, 1; jne 1; ret
    let s = source("x64", false, &[0x8d, 0x04, 0x77, 0x87, 0xf7, 0x83, 0xea, 0x01, 0x75, 0xf6, 0xc3]);
    let sets = ["a1 = a2;", "a2 = a1;"].map(|x| s.lines().any(|l| l.trim() == x));
    assert_eq!(sets.iter().filter(|x| **x).count(), 1, "{s}");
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

/// A jump to another function under a condition is a call of it, not the end.
#[test]
fn a_jump_away_under_a_condition_is_a_call() {
    // test edi, edi; je 0x402000; mov eax, 1; ret
    let s = source("x64", false, &[0x85, 0xff, 0x0f, 0x84, 0xf8, 0x0f, 0, 0, 0xb8, 1, 0, 0, 0, 0xc3]);
    assert!(s.contains("sub_00402000(") && s.contains("return 1;"), "{s}");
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

/// 16-bit x86 code, in the language of its compilers.
fn short(code: &[u8]) -> String {
    let l = lifter("x86-16").expect("a processor");
    let mut laid = laid("x86-16", false, code);
    laid.image.short = true;
    let language = Language { long: "long", unsigned_long: "unsigned long", suffix: "L", short: true, ..PLAIN };
    let any = Any::new(laid, None, language, &l).expect("a convention");
    any.decompile(&l).remove(0).text.expect("a source")
}

/// The same for a compiler that keeps variables where the source has them.
fn steady(code: &[u8]) -> String {
    let l = lifter("x86-16").expect("a processor");
    let mut laid = laid("x86-16", false, code);
    laid.image.short = true;
    let habits = Habits { merges: true, ..PLAIN.habits };
    let language = Language { long: "long", unsigned_long: "unsigned long", suffix: "L", short: true, habits, ..PLAIN };
    let any = Any::new(laid, None, language, &l).expect("a convention");
    any.decompile(&l).remove(0).text.expect("a source")
}

/// A word is an `int` and an address takes one: `int f(int *a, int n)`.
#[test]
fn a_word_of_two_bytes_is_an_int() {
    // push bp; mov bp, sp; mov bx, [bp+4]; mov ax, [bx+2]; add ax, [bp+6]; pop bp; ret
    let s = short(&[0x55, 0x8b, 0xec, 0x8b, 0x5e, 0x04, 0x8b, 0x47, 0x02, 0x03, 0x46, 0x06, 0x5d, 0xc3]);
    assert!(s.contains("int sub_") && s.contains("a1") && s.contains("a2") && !s.contains("a3"), "{s}");
    assert!(!s.contains("short") && !s.contains("long"), "{s}");
}

/// Both halves of a number are one `long`: added, compared and given back.
#[test]
fn two_words_are_a_long() {
    // push bp; mov bp, sp; mov ax, [bp+4]; mov dx, [bp+6]; add ax, [bp+8]; adc dx, [bp+10]; pop bp; ret
    let s = short(&[0x55, 0x8b, 0xec, 0x8b, 0x46, 0x04, 0x8b, 0x56, 0x06, 0x03, 0x46, 0x08, 0x13, 0x56, 0x0a, 0x5d, 0xc3]);
    assert!(s.contains("long sub_") && s.contains("return a1 + a2;"), "{s}");
    // push bp; mov bp, sp; mov ax, [bp+6]; mov dx, [bp+4]; cmp ax, [bp+10]; jg L; jl M; cmp dx, [bp+8]; jae L;
    // M: mov ax, 1; jmp E; L: xor ax, ax; E: pop bp; ret
    let s = short(&[
        0x55, 0x8b, 0xec, 0x8b, 0x46, 0x06, 0x8b, 0x56, 0x04, 0x3b, 0x46, 0x0a, 0x7f, 0x0c, 0x7c, 0x05, 0x3b, 0x56, 0x08, 0x73, 0x05, 0xb8, 0x01, 0x00, 0xeb,
        0x02, 0x33, 0xc0, 0x5d, 0xc3,
    ]);
    assert!(s.contains("a1 < a2") || s.contains("a1 >= a2") || s.contains("a2 > a1"), "{s}");
}

/// An address with a segment is a `far` one, and what's read there isn't in near data.
#[test]
fn a_segment_makes_an_address_far() {
    // push bp; mov bp, sp; les bx, [bp+4]; mov al, es:[bx+2]; mov ah, 0; pop bp; ret
    let s = short(&[0x55, 0x8b, 0xec, 0xc4, 0x5e, 0x04, 0x26, 0x8a, 0x47, 0x02, 0xb4, 0x00, 0x5d, 0xc3]);
    assert!(s.contains("char far *a1") && !s.contains("a2"), "{s}");
}

/// What's added to a pointer before its old value is used is added right after: `*p++`.
#[test]
fn a_pointer_is_stepped_where_its_used() {
    // push bp; mov bp, sp; push si; push di; mov si, [bp+4]; mov di, [bp+6];
    // L: mov bx, di; inc di; mov al, [bx]; mov bx, si; inc si; mov [bx], al; or al, al; jne L; pop di; pop si; pop bp; ret
    let s = short(&[
        0x55, 0x8b, 0xec, 0x56, 0x57, 0x8b, 0x76, 0x04, 0x8b, 0x7e, 0x06, 0x8b, 0xdf, 0x47, 0x8a, 0x07, 0x8b, 0xde, 0x46, 0x88, 0x07, 0x0a, 0xc0, 0x75, 0xf2,
        0x5f, 0x5e, 0x5d, 0xc3,
    ]);
    assert_eq!(s.matches("++").count(), 2, "{s}");
    assert!(s.starts_with("void") || s.contains("\nvoid"), "{s}");
}

/// A body right before its loop's test is more than the step of a `for`.
#[test]
fn a_loops_body_stays_in_it() {
    // push bp; mov bp, sp; push si; mov si, [bp+4]; jmp T; B: mov word [si], 0; inc si; inc si; T: cmp si, [bp+6]; jb B;
    // pop si; pop bp; ret
    let s = short(&[0x55, 0x8b, 0xec, 0x56, 0x8b, 0x76, 0x04, 0xeb, 0x06, 0xc7, 0x04, 0x00, 0x00, 0x46, 0x46, 0x3b, 0x76, 0x06, 0x72, 0xf5, 0x5e, 0x5d, 0xc3]);
    assert_eq!(s.matches("= 0;").count(), 1, "{s}");
}

/// A word is widened to be read, and what that put above it is nowhere in memory.
#[test]
fn a_word_has_nothing_above_it() {
    // push bp; mov bp, sp; mov dx, [bp+4]; mov ax, dx; mov cx, dx; mov al, ah; mov dx, ax; mov al, dl; mov ah, cl; pop bp; ret
    let l = lifter("x86-16").expect("a processor");
    let code = [0x55, 0x8b, 0xec, 0x8b, 0x56, 0x04, 0x8b, 0xc2, 0x8b, 0xca, 0x8a, 0xc4, 0x8b, 0xd0, 0x8a, 0xc2, 0x8a, 0xe1, 0x5d, 0xc3];
    let mut laid = laid("x86-16", false, &code);
    laid.image.short = true;
    let language = Language { long: "long", unsigned_long: "unsigned long", suffix: "L", short: true, ..PLAIN };
    let any = Any::new(laid, None, language, &l).expect("a convention");
    let text = any.decompile(&l).remove(0).text.unwrap_or_default();
    assert!(!text.contains("(int *)&a1)[1]"), "{text}");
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

/// What a call gave and the variable it's put in are one where nothing sets either in between.
#[test]
fn a_copy_that_only_starts_a_variable_is_that_variable() {
    // push bp; mov bp, sp; push si; call f; mov si, ax; inc ax; cmp ax, 10; jbe L; xor si, si; L: mov ax, si; pop si; pop bp; ret
    let s = steady(&[0x55, 0x8b, 0xec, 0x56, 0xe8, 0xf9, 0x07, 0x8b, 0xf0, 0x40, 0x3d, 0x0a, 0x00, 0x76, 0x02, 0x33, 0xf6, 0x8b, 0xc6, 0x5e, 0x5d, 0xc3]);
    assert_eq!(s.lines().filter(|l| l.starts_with("    int i") && l.ends_with(';')).count(), 1, "{s}");
}

/// One that's kept on the stack and then put in a register is another variable's.
#[test]
fn a_variable_put_in_another_is_two() {
    // push bp; mov bp, sp; dec sp; dec sp; push si; call f; mov [bp-2], ax; mov si, [bp-2]; mov word [si+4], 5; mov ax, si;
    // pop si; mov sp, bp; pop bp; ret
    let s = steady(&[
        0x55, 0x8b, 0xec, 0x4c, 0x4c, 0x56, 0xe8, 0xf7, 0x07, 0x89, 0x46, 0xfe, 0x8b, 0x76, 0xfe, 0xc7, 0x44, 0x04, 0x05, 0x00, 0x8b, 0xc6, 0x5e, 0x8b, 0xe5,
        0x5d, 0xc3,
    ]);
    assert_eq!(s.lines().filter(|l| l.starts_with("    ") && l.ends_with(';') && !l.contains(['=', '(']) && !l.contains("return")).count(), 2, "{s}");
}

/// A word whose sign fills the register above it is given back as a `long`.
#[test]
fn a_word_given_back_with_its_sign_is_a_long() {
    // push bp; mov bp, sp; mov ax, [bp+4]; cwd; pop bp; ret
    let s = steady(&[0x55, 0x8b, 0xec, 0x8b, 0x46, 0x04, 0x99, 0x5d, 0xc3]);
    assert!(s.contains("long sub_") && s.contains("return"), "{s}");
}

/// A word compared as a `long` with a number of two words is one comparison.
#[test]
fn a_word_compared_as_a_long_is_compared_once() {
    // push bp; mov bp, sp; mov bx, [bp+4]; mov ax, [bx+6]; cwd; cmp dx, 1dh; jne N; cmp ax, 4a11h; je Y; N: xor ax, ax; jmp E;
    // Y: mov ax, 1; E: pop bp; ret
    let s = short(&[
        0x55, 0x8b, 0xec, 0x8b, 0x5e, 0x04, 0x8b, 0x47, 0x06, 0x99, 0x83, 0xfa, 0x1d, 0x75, 0x05, 0x3d, 0x11, 0x4a, 0x74, 0x04, 0x33, 0xc0, 0xeb, 0x03, 0xb8,
        0x01, 0x00, 0x5d, 0xc3,
    ]);
    assert!(s.contains("1d4a11") || s.contains(&0x1d_4a11.to_string()), "{s}");
}

/// Variables are given their first values in the order the code has.
#[test]
fn first_values_keep_their_order() {
    // push bp; mov bp, sp; push si; push di; xor di, di; xor si, si; jmp T; B: add di, si; inc si; T: cmp si, [bp+4]; jl B;
    // mov ax, di; pop di; pop si; pop bp; ret
    let s = steady(&[
        0x55, 0x8b, 0xec, 0x56, 0x57, 0x33, 0xff, 0x33, 0xf6, 0xeb, 0x03, 0x03, 0xfe, 0x46, 0x3b, 0x76, 0x04, 0x7c, 0xf8, 0x8b, 0xc7, 0x5f, 0x5e, 0x5d, 0xc3,
    ]);
    let given = s.split("return ").nth(1).and_then(|r| r.split(';').next()).expect("a result");
    assert!(s.lines().find(|l| l.contains("= 0;")).is_some_and(|l| l.contains(given)), "{s}");
}

/// Two steps of one right after each other are one step of a word.
#[test]
fn a_step_of_two_bytes_is_one_step() {
    // push bp; mov bp, sp; push si; mov si, [bp+4]; jmp T; B: mov word [si], 0; inc si; inc si; T: cmp si, [bp+6]; jb B; pop si; pop bp; ret
    let s = steady(&[0x55, 0x8b, 0xec, 0x56, 0x8b, 0x76, 0x04, 0xeb, 0x06, 0xc7, 0x04, 0x00, 0x00, 0x46, 0x46, 0x3b, 0x76, 0x06, 0x72, 0xf5, 0x5e, 0x5d, 0xc3]);
    assert_eq!(s.matches("++").count(), 1, "{s}");
    assert!(!s.contains("+ 1"), "{s}");
}

/// What a pointer goes through one after another is as large as its steps.
#[test]
fn a_structure_is_as_large_as_the_steps_over_it() {
    // push bp; mov bp, sp; push si; mov si, [bp+4]; jmp T; B: mov word [si+2], 0; add si, 10; T: cmp si, [bp+6]; jb B; pop si; pop bp; ret
    let s = steady(&[
        0x55, 0x8b, 0xec, 0x56, 0x8b, 0x76, 0x04, 0xeb, 0x08, 0xc7, 0x44, 0x02, 0x00, 0x00, 0x83, 0xc6, 0x0a, 0x3b, 0x76, 0x06, 0x72, 0xf3, 0x5e, 0x5d, 0xc3,
    ]);
    assert!(s.contains("++") && !s.contains("+ 10"), "{s}");
}

/// A number in memory that's looked at and then changed is `p->n--`.
#[test]
fn a_place_is_changed_after_its_looked_at() {
    // push bp; mov bp, sp; mov bx, [bp+4]; mov ax, [bx+2]; dec word [bx+2]; or ax, ax; je L; mov word [bx], 5; L: pop bp; ret
    let s = short(&[0x55, 0x8b, 0xec, 0x8b, 0x5e, 0x04, 0x8b, 0x47, 0x02, 0xff, 0x4f, 0x02, 0x0b, 0xc0, 0x74, 0x04, 0xc7, 0x07, 0x05, 0x00, 0x5d, 0xc3]);
    assert!(s.lines().any(|l| l.contains("if (") && l.contains("--")), "{s}");
}

/// A pointer stepped first in a loop is stepped after what's read behind it.
#[test]
fn a_step_moved_to_the_end_is_after_the_last_look() {
    // push bp; mov bp, sp; push si; mov si, [bp+4]; mov dx, [bp+6]; xor cx, cx; jmp T; B: add si, 2; add cx, [si-2];
    // T: mov ax, dx; dec dx; or ax, ax; jne B; mov ax, cx; pop si; pop bp; ret
    let code = [
        0x55, 0x8b, 0xec, 0x56, 0x8b, 0x76, 0x04, 0x8b, 0x56, 0x06, 0x33, 0xc9, 0xeb, 0x06, 0x83, 0xc6, 0x02, 0x03, 0x4c, 0xfe, 0x8b, 0xc2, 0x4a, 0x0b, 0xc0,
        0x75, 0xf3, 0x8b, 0xc1, 0x5e, 0x5d, 0xc3,
    ];
    let l = lifter("x86-16").expect("a processor");
    let mut laid = laid("x86-16", false, &code);
    laid.image.short = true;
    let habits = Habits { alone: true, ..PLAIN.habits };
    let language = Language { long: "long", unsigned_long: "unsigned long", suffix: "L", short: true, habits, ..PLAIN };
    let s = Any::new(laid, None, language, &l).expect("a convention").decompile(&l).remove(0).text.expect("a source");
    let (step, look) = (s.find("a1++"), s.find("*a1"));
    assert!(s.contains("*a1++") || s.contains("[-1]") || look < step, "{s}");
}

/// `m -= k` is done in memory, and `m = m - k` isn't.
#[test]
fn a_place_worked_on_in_a_register_is_written_as_that() {
    // push bp; mov bp, sp; mov bx, [bp+4]; ... ; pop bp; ret
    let of = |middle: &[u8]| short(&[&[0x55, 0x8b, 0xec, 0x8b, 0x5e, 0x04][..], middle, &[0x5d, 0xc3]].concat());
    // mov ax, [bp+6]; sub [bx+2], ax
    let there = of(&[0x8b, 0x46, 0x06, 0x29, 0x47, 0x02]);
    // mov ax, [bx+2]; sub ax, [bp+6]; mov [bx+2], ax
    let anew = of(&[0x8b, 0x47, 0x02, 0x2b, 0x46, 0x06, 0x89, 0x47, 0x02]);
    assert!(there.contains("-=") && !anew.contains("-="), "{there}{anew}");
}

/// A zero in a register put in two places was written once.
#[test]
fn one_zero_in_two_places_is_one_statement() {
    // push bp; mov bp, sp; mov bx, [bp+4]; xor ax, ax; mov [bx+2], ax; mov [bx+6], ax; pop bp; ret
    let s = steady(&[0x55, 0x8b, 0xec, 0x8b, 0x5e, 0x04, 0x33, 0xc0, 0x89, 0x47, 0x02, 0x89, 0x47, 0x06, 0x5d, 0xc3]);
    assert_eq!(s.matches("= 0").count(), 1, "{s}");
}

/// ESI has no name for its lowest byte: bringing it to EAX to store that gives nothing back.
#[test]
fn a_byte_put_away_is_not_given_back() {
    // push esi; mov esi, [esp+8]; mov eax, esi; mov ecx, [esp+12]; mov [ecx], al; pop esi; ret
    let away = source("x86", false, &[0x56, 0x8b, 0x74, 0x24, 0x08, 0x89, 0xf0, 0x8b, 0x4c, 0x24, 0x0c, 0x88, 0x01, 0x5e, 0xc3]);
    assert!(away.contains("void sub_") && !away.contains("return"), "{away}");
    // The same without the store: then it's for the caller.
    let back = source("x86", false, &[0x56, 0x8b, 0x74, 0x24, 0x08, 0x89, 0xf0, 0x5e, 0xc3]);
    assert!(back.contains("return a1;"), "{back}");
}

/// A jump out of the function on a condition leaves the other way as it was.
#[test]
fn a_way_out_on_a_condition_is_one_of_two() {
    // cmp dword ptr [esp+4], 7; ja out of here; mov eax, [esp+4]; ret
    let s = source("x86", false, &[0x83, 0x7c, 0x24, 0x04, 0x07, 0x0f, 0x87, 0x00, 0x10, 0x00, 0x00, 0x8b, 0x44, 0x24, 0x04, 0xc3]);
    assert!(s.contains("if (") && s.contains("return a1;"), "{s}");
}

/// An argument that's kept while something else is called is still the next call's.
#[test]
fn an_argument_put_back_is_given() {
    // addiu sp, -24; sw ra, 20(sp); sw s0, 16(sp); jal A; move s0, a0; jal B; move a0, s0; lw ra;
    // lw s0; jr ra; addiu sp, 24
    let s = mips(&[0x27bd_ffe8, 0xafbf_0014, 0xafb0_0010, 0x0c10_2000, 0x0080_8021, 0x0c10_2400, 0x0200_2021, 0x8fbf_0014, 0x8fb0_0010, RETURN, 0x27bd_0018]);
    assert!(s.contains("sub_00409000(a1)"), "{s}");
}

const SMALL_DATA: &[u8] = include_bytes!("../data/small_data_ppc.elf");

fn all_of(laid: Laid) -> Vec<Result<String, String>> {
    let l = lifter("powerpc").expect("a processor");
    Any::new(laid, None, PLAIN, &l).expect("a convention").decompile(&l).into_iter().map(|w| w.text).collect()
}

/// A program without names says in its first code where each register of small data points, and has
/// GCC's code that takes registers back, which no function goes on in.
#[test]
fn a_program_says_where_its_small_data_is() {
    let l = lifter("powerpc").expect("a processor");
    let laid = craft_anything_decompile::linked::read(SMALL_DATA, false).expect("a program").functions(&l);
    let bases = laid.bases.clone().expect("a linked program");
    assert_ne!(bases["r13"], bases["r2"]);
    let all = all_of(laid);
    let sources: Vec<&String> = all.iter().flatten().collect();
    let places = |s: &str| s.match_indices("DAT_").map(|(k, _)| s[k..k + 12].to_string()).collect::<std::collections::BTreeSet<String>>();
    assert!(sources.iter().any(|s| places(s).len() == 3), "{all:#?}");
    let many = sources.iter().find(|s| s.contains(" * ")).unwrap_or_else(|| panic!("{all:#?}"));
    assert!(many.contains("return ") && !many.contains("return sub_"), "{many}");
}

/// Not knowing where small data is isn't taken for any address.
#[test]
fn small_data_from_nowhere_is_an_error() {
    let l = lifter("powerpc").expect("a processor");
    let mut laid = craft_anything_decompile::linked::read(SMALL_DATA, false).expect("a program").functions(&l);
    laid.bases = Some(Default::default());
    assert!(all_of(laid).iter().any(|t| t.as_ref().is_err_and(|e| e.contains("small data"))));
}

/// PowerPC code that asks where it is reads the numbers it has there.
#[test]
fn code_that_can_be_anywhere_knows_where_it_is() {
    // mflr r0; bcl 20,31,$+8; .long 0x1234; mflr r9; mtlr r0; lwz r3,0(r9); blr
    let s = source("powerpc", true, &words(&[0x7c08_02a6, 0x429f_0009, 0x1234, 0x7d28_02a6, 0x7c08_03a6, 0x8069_0000, 0x4e80_0020], true));
    assert!(!s.contains("sub_00401008") && (s.contains("return 0x1234;") || s.contains("return 4660;")), "{s}");
}

/// Arithmetic that rounds to four bytes in registers of eight is arithmetic on numbers of four.
#[test]
fn rounded_fractions_are_small_ones() {
    // fmuls f1,f1,f2; blr
    let s = source("powerpc", true, &words(&[0xec21_00b2, 0x4e80_0020], true));
    assert!(s.contains("float a1, float a2") && !s.contains("double"), "{s}");
}

/// The register that counts down is there for a loop that counts up.
#[test]
fn a_counted_loop_counts_up() {
    // cmpwi r4,0; blelr; li r0,0; mtctr r4; stb r0,0(r3); addi r3,r3,1; bdnz -8; blr
    let code = [0x2c04_0000, 0x4c81_0020, 0x3800_0000, 0x7c89_03a6, 0x9803_0000, 0x3863_0001, 0x4200_fff8, 0x4e80_0020];
    let s = source("powerpc", true, &words(&code, true));
    assert!(s.contains(" + 1;") && !s.contains(" - 1"), "{s}");
}

/// A fraction made a whole number and then compared isn't what a comparison of two gave.
#[test]
fn a_converted_fraction_is_no_comparison() {
    // trunc.w.s f0, f12; mfc1 v0, f0; jr ra; slt v0, v0, zero
    let s = mips(&[0x4600_600d, 0x4402_0000, RETURN, 0x0040_102a]);
    assert!(s.contains("(int)a1"), "{s}");
}

/// Registers that are only pushed for room, and taken off for the same, hold nothing: three numbers
/// put there are one thing with an address.
#[test]
fn room_made_by_pushing_holds_what_is_put_there() {
    // stmdb sp!, {r1, r2, r3, lr}; ldr r2, [r1]; str r2, [sp]; ldr r2, [r1, #4]; str r2, [sp, #4]; ldr r1, [r1, #8]; str r1, [sp, #8];
    // mov r1, sp; bl 0x409000; ldmia sp!, {r1, r2, r3, lr}; bx lr
    let code = [0xe92d_400e, 0xe591_2000, 0xe58d_2000, 0xe591_2004, 0xe58d_2004, 0xe591_1008, 0xe58d_1008, 0xe1a0_100d, 0xeb00_1ff6, 0xe8bd_400e, 0xe12f_ff1e];
    let l = lifter("arm").expect("a processor");
    let mut file = laid("arm", false, &words(&code, false));
    file.missing = [(0x0040_9000, "sub_00409000".to_string())].into();
    let language = Language { habits: Habits { rooms: true, ..Habits::default() }, ..PLAIN };
    let s = Any::new(file, None, language, &l).expect("a convention").decompile(&l).remove(0).text.expect("a source");
    assert!(s.contains("field_8 = ") && s.contains("sub_00409000(a1, "), "{s}");
}

/// ARM code as ADS writes it, with another function at 0x409000.
fn by_ads(code: &[u32]) -> String {
    let l = lifter("arm").expect("a processor");
    let mut file = laid("arm", false, &words(code, false));
    file.missing = [(0x0040_9000, "sub_00409000".to_string())].into();
    let language = Language { habits: Habits { rooms: true, elses_first: true, second_first: true, ..Habits::default() }, ..PLAIN };
    Any::new(file, None, language, &l).expect("a convention").decompile(&l).remove(0).text.expect("a source")
}

/// A jump to another function on a condition is a call made on that condition.
#[test]
fn a_last_call_can_be_made_on_a_condition() {
    // cmp r1, #0; bne 0x409000; mov r0, #3; bx lr
    let s = by_ads(&[0xe351_0000, 0x1a00_1ffd, 0xe3a0_0003, 0xe12f_ff1e]);
    assert!(s.contains("sub_00409000(") && s.contains("return 3") && s.contains("if ("), "{s}");
}

/// A table of jumps, one for each number, is a `switch`.
#[test]
fn a_table_of_jumps_is_a_switch() {
    // cmp r0, #2; addls pc, pc, r0, lsl #2; b other; b zero; b one; b two; and `mov r0, #...; bx lr` for each
    let code = [
        0xe350_0002,
        0x908f_f100,
        0xea00_0008,
        0xea00_0001,
        0xea00_0002,
        0xea00_0003,
        0xe3a0_0005,
        0xe12f_ff1e,
        0xe3a0_0009,
        0xe12f_ff1e,
        0xe3a0_0006,
        0xe12f_ff1e,
        0xe3a0_0000,
        0xe12f_ff1e,
    ];
    let s = by_ads(&code);
    assert!(s.contains("switch") && s.contains("return 9") && s.contains("return 6"), "{s}");
}

/// An argument put over what a variable held is given to the variable, not where the argument lives.
#[test]
fn an_argument_put_in_a_variable_is_no_home() {
    // stmdb sp!, {r0-r4, lr}; mov r4, #0; str r4, [sp, #12]; strb r1, [sp, #12]; add r1, sp, #12; bl 0x409000; ldmia sp!, {r0-r4, lr}; bx lr
    let s = by_ads(&[0xe92d_401f, 0xe3a0_4000, 0xe58d_400c, 0xe5cd_100c, 0xe28d_100c, 0xeb00_1ff9, 0xe8bd_401f, 0xe12f_ff1e]);
    assert!(s.contains("a2;"), "{s}");
}

/// Instructions done on one condition with others between them are one `if`.
#[test]
fn a_condition_asked_twice_is_one() {
    // cmp r1, #0; strne r2, [r0]; ldr r3, [r0, #8]; strne r3, [r0, #4]; bx lr
    let s = by_ads(&[0xe351_0000, 0x1580_2000, 0xe590_3008, 0x1580_3004, 0xe12f_ff1e]);
    assert_eq!(s.matches("if (").count(), 1, "{s}");
}

/// An ending the compiler made one of is written out on each way to it.
#[test]
fn endings_put_together_are_written_apart() {
    // if (a[27]) a[2] = 0, a[3] = 0; else if (a[5]) a[2] = 1, a[3] = 1; else if (a[6]) a[2] = 2, a[3] = 2; return 1;
    let code = [
        0xe590_106c,
        0xe351_0000,
        0x13a0_1000,
        0x1a00_0007,
        0xe590_1014,
        0xe351_0000,
        0x13a0_1001,
        0x1a00_0003,
        0xe590_1018,
        0xe351_0000,
        0x0a00_0002,
        0xe3a0_1002,
        0xe580_1008,
        0xe580_100c,
        0xe3a0_0001,
        0xe12f_ff1e,
    ];
    let s = by_ads(&code);
    assert!(!s.contains("goto") && s.matches("= 1;").count() == 2 && s.matches("= 2;").count() == 2, "{s}");
}

/// A number just found to be nothing, and given back without being copied, was written as nothing.
#[test]
fn what_is_known_to_be_nothing_is_written_so() {
    // stmdb sp!, {r4, lr}; bl 0x409000; movs r4, r0; beq end; mov r0, r4; bl 0x409000; mov r0, #1; end: ldmia sp!, {r4, lr}; bx lr
    let s = by_ads(&[0xe92d_4010, 0xeb00_1ffe, 0xe1b0_4000, 0x0a00_0002, 0xe1a0_0004, 0xeb00_1ffa, 0xe3a0_0001, 0xe8bd_4010, 0xe12f_ff1e]);
    assert!(s.contains("return 0") || s.contains("= 0"), "{s}");
}

/// A loop whose test comes after its body has all of that in its `while`.
#[test]
fn a_loops_test_sets_what_it_tests() {
    // while ((c = a[*at]) != 44 && c != 10) to[n] = c, n++, ++*at; ++*at; to[n] = 0; return pair(to, n) + 1;
    let code = [
        0xe92d_4008,
        0xe3a0_3000,
        0xea00_0004,
        0xe7c2_c003,
        0xe591_c000,
        0xe283_3001,
        0xe28c_c001,
        0xe581_c000,
        0xe591_c000,
        0xe7d0_c00c,
        0xe35c_002c,
        0x135c_000a,
        0x1aff_fff5,
        0xe591_0000,
        0xe280_0001,
        0xe581_0000,
        0xe3a0_0000,
        0xe7c2_0003,
        0xe1a0_0002,
        0xe1a0_1003,
        0xeb00_1fea,
        0xe8bd_4008,
        0xe280_0001,
        0xe12f_ff1e,
    ];
    let s = by_ads(&code);
    assert!(s.contains("while ((") && !s.contains("break"), "{s}");
}

/// Of two numbers given back on one condition, the one set first is the first `return`.
#[test]
fn the_first_of_two_returns_is_written_first() {
    // pair(1, 2); if (x[1] <= x[2]) return 0; x[2]++; return 1; and with the ways changed round
    let code = [
        0xe92d_4010,
        0xe1a0_4000,
        0xe3a0_0001,
        0xe3a0_1002,
        0xeb00_1ffa,
        0xe594_0008,
        0xe594_1004,
        0xe151_0000,
        0xc280_0001,
        0xc584_0008,
        0xe8bd_4010,
        0xd3a0_0000,
        0xc3a0_0001,
        0xe12f_ff1e,
    ];
    let s = by_ads(&code);
    assert!(s.find("return 0") < s.find("return 1"), "{s}");
    let code = [
        0xe92d_4010,
        0xe1a0_4000,
        0xe3a0_0001,
        0xe3a0_1002,
        0xeb00_1ffa,
        0xe594_0008,
        0xe594_1004,
        0xe151_0000,
        0xc280_0001,
        0xc584_0008,
        0xe8bd_4010,
        0xc3a0_0001,
        0xd3a0_0000,
        0xe12f_ff1e,
    ];
    let s = by_ads(&code);
    assert!(s.find("return 1") < s.find("return 0"), "{s}");
}

/// A call through an object that's the last thing done is made once.
#[test]
fn a_last_call_through_an_object_is_made_once() {
    // return ((F)((int *)s->x[0])[4])(s, 16, a, 0);
    let code = [0xe590_2000, 0xe3a0_3000, 0xe592_c010, 0xe1a0_2001, 0xe3a0_1010, 0xe12f_ff1c];
    let s = by_ads(&code);
    assert_eq!(s.matches("16").count(), 1, "{s}");
}

/// A condition the compiler asked again on one way only is a second `if` for both.
#[test]
fn a_condition_asked_again_on_one_way_is_an_if_of_its_own() {
    // if (x[1] > 0) { x[1] -= x[2]; pair(x[3], 1); } if (x[1] <= 0) x[1] = 0; x[4] = 1; return 0;
    let code = [
        0xe92d_4010,
        0xe1a0_4000,
        0xe590_0004,
        0xe350_0000,
        0xda00_0008,
        0xe594_1008,
        0xe040_0001,
        0xe584_0004,
        0xe594_000c,
        0xe3a0_1001,
        0xeb00_1ff4,
        0xe594_0004,
        0xe350_0000,
        0xca00_0001,
        0xe3a0_0000,
        0xe584_0004,
        0xe3a0_0001,
        0xe584_0010,
        0xe8bd_4010,
        0xe3a0_0000,
        0xe12f_ff1e,
    ];
    let s = by_ads(&code);
    assert!(!s.contains("goto") && !s.contains("else") && s.matches("if (").count() == 2, "{s}");
}

/// Room taken with the first register, and given back without loading it, is a function that gives something back.
#[test]
fn how_room_is_given_back_tells_of_a_result() {
    // return ((Eight)((int *)s->x[0])[4])(s, a, b, c, d, e, f, g);
    let code = [
        0xe92d_407f,
        0xe1a0_6003,
        0xe28d_3020,
        0xe1a0_5002,
        0xe1a0_4001,
        0xe1a0_c000,
        0xe893_000f,
        0xe88d_000f,
        0xe59c_0000,
        0xe1a0_3006,
        0xe590_e010,
        0xe1a0_000c,
        0xe1a0_c00e,
        0xe28f_e008,
        0xe1a0_2005,
        0xe1a0_1004,
        0xe12f_ff1c,
        0xe28d_d010,
        0xe8bd_4070,
        0xe12f_ff1e,
    ];
    let s = by_ads(&code);
    assert!(s.contains("return"), "{s}");
}

/// A call given what a variable had is made before the variable is given more, wherever it's written.
#[test]
fn a_variable_moves_on_after_what_needed_it() {
    // for (i = 0; i < n; i++) s->x[9] += f(t[i], n); with the step between the call and the store
    let code = [
        0xe92d_40f8,
        0xe1a0_5000,
        0xe3a0_0000,
        0xe585_0024,
        0xe1a0_7001,
        0xe1a0_6002,
        0xe3a0_4000,
        0xea00_0006,
        0xe7d7_0004,
        0xe1a0_1006,
        0xeb00_1ff4,
        0xe595_1024,
        0xe284_4001,
        0xe080_0001,
        0xe585_0024,
        0xe154_0006,
        0xbaff_fff6,
        0xe8bd_40f8,
        0xe12f_ff1e,
    ];
    let s = by_ads(&code);
    let call = s.find("= sub_00409000(").or_else(|| s.find("sub_00409000(*")).unwrap_or_else(|| panic!("{s}"));
    let step = s.rfind(" + 1").unwrap_or_else(|| panic!("{s}"));
    // What a `for` says of each time round is done after it.
    assert!(call < step || s.contains("for ("), "{s}");
}

/// Numbers without a sign that are less than all those asked for by name are among what's below a limit.
#[test]
fn numbers_from_nothing_up_are_not_forgotten() {
    // if (c < 11 && c != 5 && c != 6 && k->x) g(k->x, n);
    let code = [
        0xe92d_4070,
        0xe5d0_4004,
        0xe1a0_5000,
        0xe590_0000,
        0xe1a0_6001,
        0xe350_0000,
        0x11a0_1004,
        0x11a0_0006,
        0x1b00_1ff6,
        0xe354_000b,
        0x2a00_0006,
        0xe354_0005,
        0x1354_0006,
        0x1595_0008,
        0x1350_0000,
        0x11a0_1006,
        0x18bd_4070,
        0x1a00_1fed,
        0xe8bd_4070,
        0xe12f_ff1e,
    ];
    let s = by_ads(&code);
    assert!(!s.contains("switch") || s.contains("case 0:"), "{s}");
}

/// A comparison with a number that takes two instructions is one.
#[test]
fn a_long_number_is_compared_with_once() {
    // if (code < 258) return f(n, 1); if (code > 258) return f(n, 2); return n;
    let code = [0xe1a0_2000, 0xe252_cf40, 0xa25c_c002, 0xe1a0_0001, 0xb3a0_1001, 0xba00_0001, 0xd12f_ff1e, 0xe3a0_1002, 0xea00_1ff6];
    let s = by_ads(&code);
    assert!(s.contains("258") && !s.contains("256"), "{s}");
}

/// What a function in the same file leaves alone may be kept in such a register over a call of it,
/// also where that one jumps through a table.
#[test]
fn a_register_a_callee_leaves_alone_is_kept() {
    // stmdb sp!, {lr}; mov r2, r1; bl F; ldmia sp!, {lr}; mul r0, r2, r0; bx lr;
    // F: cmp r0, #1; addls pc, pc, r0, lsl #2; b C; b A; b B; A: mov r0, #5; bx lr; B: mov r0, #6; bx lr; C: mov r0, #0; bx lr
    let code = [
        0xe52d_e004,
        0xe1a0_2001,
        0xeb00_0002,
        0xe49d_e004,
        0xe000_0092,
        0xe12f_ff1e,
        0xe350_0001,
        0x908f_f100,
        0xea00_0005,
        0xea00_0000,
        0xea00_0001,
        0xe3a0_0005,
        0xe12f_ff1e,
        0xe3a0_0006,
        0xe12f_ff1e,
        0xe3a0_0000,
        0xe12f_ff1e,
    ];
    let l = lifter("arm").expect("a processor");
    let mut file = laid("arm", false, &words(&code, false));
    let second = AT + 24;
    file.functions[0].size = 24;
    file.functions.push(Named { at: second, size: 44, name: "g".into(), local: false, shared: false });
    let language = Language { habits: Habits { rooms: true, elses_first: true, second_first: true, ..Habits::default() }, ..PLAIN };
    let s = Any::new(file, None, language, &l).expect("a convention").decompile(&l).remove(0).text.expect("a source");
    assert!(s.contains("a2") && s.contains(" * "), "{s}");
}

/// A pointer that's called from `ip` found every register for arguments taken, also where they came in so.
#[test]
fn a_call_by_the_last_register_hands_on_all() {
    // ldr ip, [r0]; ldr ip, [ip, #0x14]; bx ip
    let s = by_ads(&[0xe590_c000, 0xe59c_c014, 0xe12f_ff1c]);
    assert!(s.contains("a1, a2, a3, a4);"), "{s}");
}

/// How far a byte is stored in one instruction tells whether it has a sign.
#[test]
fn a_far_bytes_address_tells_its_sign() {
    // ((unsigned char *)s)[0x1234] = v; and the same with a sign
    let (bare, signed) = (by_ads(&[0xe280_0d40, 0xe5c0_1234, 0xe12f_ff1e]), by_ads(&[0xe280_0d48, 0xe5c0_1034, 0xe12f_ff1e]));
    assert!(bare.contains("unsigned char") && !signed.contains("unsigned char"), "{bare}{signed}");
}

/// A number held in a register over a call was a variable's.
#[test]
fn a_number_held_over_a_call_is_a_variable() {
    // int z = 0; int r = f(a, 1); r += f(r, z); return r;
    let s = by_ads(&[0xe92d_4038, 0xe3a0_5000, 0xe3a0_1001, 0xeb00_1ffb, 0xe1a0_4000, 0xe1a0_1005, 0xeb00_1ff8, 0xe080_0004, 0xe8bd_4038, 0xe12f_ff1e]);
    assert!(s.contains("= 0;") && !s.contains(", 0)"), "{s}");
}

/// A number stored from the second free register had its place's address worked out first.
#[test]
fn a_member_set_through_its_address_is_written_so() {
    // int *m = &x->m; x->v = 1; *m = 0; return x;
    let s = by_ads(&[0xe3a0_2001, 0xe580_2000, 0xe3a0_2000, 0xe580_2004, 0xe12f_ff1e]);
    assert!(s.lines().any(|l| l.trim_start().starts_with('*')), "{s}");
}

/// Part of a structure nothing was put in is copied with the rest: that's no argument.
#[test]
fn what_nothing_was_put_in_is_a_variable() {
    // P p; if (s->n) p.a = s->n; s->x[1] = p; with p in registers kept for the caller
    let s = by_ads(&[0xe92d_4030, 0xe590_2040, 0xe352_0000, 0x11a0_4002, 0xe280_2008, 0xe882_0030, 0xe8bd_4030, 0xe12f_ff1e]);
    assert!(s.contains("(Data_00401000* a1)"), "{s}");
}

/// Where an array on the stack stops is given to what goes through it, though nothing is there.
#[test]
fn an_arrays_end_is_an_address_in_it() {
    // P x[4]; init(x, x + 4, 8, h); x[0].b = 3; return 1;
    let s = by_ads(&[
        0xe92d_4010,
        0xe59f_3030,
        0xe24d_d020,
        0xe1a0_4000,
        0xe08f_3003,
        0xe3a0_2008,
        0xe28d_1020,
        0xe1a0_000d,
        0xeb00_1ff6,
        0xe3a0_0003,
        0xe58d_0004,
        0xe28d_d020,
        0xe8bd_4010,
        0xe3a0_0001,
        0xe12f_ff1e,
        0x0000_7fe8,
    ]);
    assert!(s.contains("+ 32"), "{s}");
}

/// A call by a register is one each time it's read, also of code that was read before.
#[test]
fn a_call_by_a_register_stays_one() {
    // stmdb sp!, {r4, lr}; ldr ip, [r0]; mov lr, pc; bx ip; add r0, r0, #1; ldmia sp!, {r4, lr}; bx lr
    let code = words(&[0xe92d_4010, 0xe590_c000, 0xe1a0_e00f, 0xe12f_ff1c, 0xe280_0001, 0xe8bd_4010, 0xe12f_ff1e], false);
    let s = source("arm", false, &code);
    assert!(s.contains("return") && s.contains("+ 1"), "{s}");
    // stmdb sp!, {r4, lr}; ldr ip, [r0]; add lr, pc, #4; mov r1, #2; bx ip; add r0, r0, #1; and the same
    let code = words(&[0xe92d_4010, 0xe590_c000, 0xe28f_e004, 0xe3a0_1002, 0xe12f_ff1c, 0xe280_0001, 0xe8bd_4010, 0xe12f_ff1e], false);
    let s = source("arm", false, &code);
    assert!(s.contains("return") && s.contains("+ 1"), "{s}");
}

/// Data that looks like loading more registers than there are is no instruction, and one that loads
/// as many as there are is.
#[test]
fn too_many_registers_are_no_instruction() {
    let l = lifter("arm").expect("a processor");
    let read = |w: u32| l.lift(&w.to_le_bytes(), 0x1000);
    // vldmdbvs r5!, {s13 and 95 more}; vldmia r0, {d0-d15}; vldmia r0, {d1 and 15 more past d31}
    assert!(read(0x6d75_6a5f).is_err() && read(0xec90_0b20).is_ok() && read(0xecd0_1b20).is_err());
}

/// A loop the function starts with has the arguments the first time round.
#[test]
fn a_loop_at_the_start_has_the_arguments() {
    // 1: lea eax, [rdi+rsi*2]; add edi, esi; sub edx, 1; jne 1; ret
    let s = source("x64", false, &[0x8d, 0x04, 0x77, 0x01, 0xf7, 0x83, 0xea, 0x01, 0x75, 0xf6, 0xc3]);
    let body = &s[s.find('{').expect("a body")..];
    assert!(["a1", "a2", "a3"].iter().all(|a| body.contains(a)), "{s}");
}

/// Copying all of a wide register doesn't make what's in it two arguments.
#[test]
fn a_wide_copy_is_one_argument() {
    // addiu sp, -32; sw ra, 28(sp); sw s0, 16(sp); sw s1, 20(sp); daddu s0, a0, zero; jal A; daddu s1, a1, zero;
    // daddu a0, s0, zero; jal B; daddu a1, s1, zero; lw ra; lw s0; lw s1; jr ra; addiu sp, 32
    let s = calling(
        &[0x0040_8000, 0x0040_9000],
        &[
            0x27bd_ffe0,
            0xafbf_001c,
            0xafb0_0010,
            0xafb1_0014,
            0x0080_802d,
            0x0c10_2000,
            0x00a0_882d,
            0x0200_202d,
            0x0c10_2400,
            0x0220_282d,
            0x8fbf_001c,
            0x8fb0_0010,
            0x8fb1_0014,
            RETURN,
            0x27bd_0020,
        ],
    );
    assert!(s.contains("sub_00409000(a1, a2)"), "{s}");
}

/// `or ax, ax` looks at a result: it doesn't put it there to be given back.
#[test]
fn a_tested_result_is_not_given_back() {
    // push bp; mov bp, sp; push word [bp+4]; call self; pop cx; or ax, ax; je L; push word [bp+6]; call self; pop cx; L: pop bp; ret
    let s = short(&[0x55, 0x8b, 0xec, 0xff, 0x76, 0x04, 0xe8, 0xf7, 0x07, 0x59, 0x0b, 0xc0, 0x74, 0x07, 0xff, 0x76, 0x06, 0xe8, 0xec, 0x07, 0x59, 0x5d, 0xc3]);
    assert!(!s.contains("return sub_"), "{s}");
}

/// What comes after a far address is the second argument, though that has two words.
#[test]
fn a_far_address_is_one_argument() {
    // push bp; mov bp, sp; les bx, [bp+4]; mov dx, [bp+6]; mov ax, es:[bx]; add ax, [bp+8]; pop bp; ret
    let s = short(&[0x55, 0x8b, 0xec, 0xc4, 0x5e, 0x04, 0x8b, 0x56, 0x06, 0x26, 0x8b, 0x07, 0x03, 0x46, 0x08, 0x5d, 0xc3]);
    assert!(s.contains("far *a1, int a2)") && s.contains("a2") && !s.contains("a3"), "{s}");
}

/// `!c` makes a word of a byte first, and `c == 0` compares the byte.
#[test]
fn a_byte_made_a_word_is_asked_with_not() {
    // push bp; mov bp, sp; mov bx, [bp+4]; ...; jne L; mov word [bx], 5; L: pop bp; ret
    let of = |middle: &[u8]| short(&[&[0x55, 0x8b, 0xec, 0x8b, 0x5e, 0x04][..], middle, &[0x75, 0x04, 0xc7, 0x07, 0x05, 0x00, 0x5d, 0xc3]].concat());
    // mov al, [bx+2]; mov ah, 0; or ax, ax
    let word = of(&[0x8a, 0x47, 0x02, 0xb4, 0x00, 0x0b, 0xc0]);
    // cmp byte [bx+2], 0
    let byte = of(&[0x80, 0x7f, 0x02, 0x00]);
    assert!(word.contains("if (!") && byte.contains("== 0)"), "{word}{byte}");
}

/// A jump to the next instruction is what's left of the other side of `c ? f() : (void)0`.
#[test]
fn a_jump_that_goes_nowhere_is_an_expressions() {
    // push bp; mov bp, sp; cmp word [bp+4], 5; jle L; push word [bp+4]; call self; pop cx; jmp L; L: pop bp; ret
    let s = short(&[0x55, 0x8b, 0xec, 0x83, 0x7e, 0x04, 0x05, 0x7e, 0x09, 0xff, 0x76, 0x04, 0xe8, 0xf1, 0xff, 0x59, 0xeb, 0x00, 0x5d, 0xc3]);
    assert!(s.contains(": (void)0;") && !s.contains("if ("), "{s}");
}

/// What's put on the stack before two ways meet is passed by the call after that.
#[test]
fn an_argument_pushed_on_each_way_is_passed() {
    // push bp; mov bp, sp; cmp word [bp+4], 0; je A; xor ax, ax; push ax; mov ax, 5; jmp C; A: mov ax, 1; push ax; mov ax, 6;
    // C: push ax; call self; add sp, 4; pop bp; ret
    let s = short(&[
        0x55, 0x8b, 0xec, 0x83, 0x7e, 0x04, 0x00, 0x74, 0x08, 0x33, 0xc0, 0x50, 0xb8, 0x05, 0x00, 0xeb, 0x07, 0xb8, 0x01, 0x00, 0x50, 0xb8, 0x06, 0x00, 0x50,
        0xe8, 0xe4, 0x07, 0x83, 0xc4, 0x04, 0x5d, 0xc3,
    ]);
    let call = s.lines().filter(|l| l.starts_with("    ")).find_map(|l| l.split("sub_00401800(").nth(1)).unwrap_or_default();
    assert!(call.contains(", "), "{s}");
}

/// The last thing in a loop that's done on a condition stays on it, where the way past it is the loop's own test.
#[test]
fn a_call_before_the_loops_test_keeps_its_condition() {
    // push bp; mov bp, sp; push si; mov si, [bp+4]; jmp T; B: cmp word [bp+6], 3; jne E; push si; call self; pop cx; jmp T;
    // E: cmp word [bp+8], 0; je T; push si; call self; pop cx; T: mov ax, si; dec si; or ax, ax; jne B; pop si; pop bp; ret
    let s = short(&[
        0x55, 0x8b, 0xec, 0x56, 0x8b, 0x76, 0x04, 0xeb, 0x18, 0x83, 0x7e, 0x06, 0x03, 0x75, 0x07, 0x56, 0xe8, 0xed, 0x07, 0x59, 0xeb, 0x0b, 0x83, 0x7e, 0x08,
        0x00, 0x74, 0x05, 0x56, 0xe8, 0xe0, 0x07, 0x59, 0x8b, 0xc6, 0x4e, 0x0b, 0xc0, 0x75, 0xe1, 0x5e, 0x5d, 0xc3,
    ]);
    // The second call is inside what asks for the third argument.
    let asks = s.lines().position(|l| l.contains("if (") && l.contains("a3")).expect("a condition");
    assert!(s.lines().nth(asks + 1).is_some_and(|l| l.contains("sub_00401800(")), "{s}");
}

/// Where two variables change at a loop's end, what one's new value needs of the other is what that was.
#[test]
fn what_a_loop_changes_last_is_changed_last() {
    // while (i < n) { x += f(t[i], x); i++; }, both short
    let s = by_ads(&[
        0xe92d_40f8,
        0xe1a0_7003,
        0xe1a0_6001,
        0xe1a0_5002,
        0xe3a0_4000,
        0xea00_0008,
        0xe7d6_0004,
        0xe1a0_1005,
        0xeb00_1ff6,
        0xe080_0005,
        0xe1a0_5800,
        0xe284_0001,
        0xe1a0_4800,
        0xe1a0_4844,
        0xe1a0_5845,
        0xe154_0007,
        0xbaff_fff4,
        0xe8bd_40f8,
        0xe12f_ff1e,
    ]);
    let (step, call) = (s.find(" + 1)"), s.rfind("sub_"));
    assert!(s.contains("for (") || step > call, "{s}");
}

/// Two ways to leave for elsewhere, with what both need between: each gives the stack back once.
#[test]
fn what_both_ways_need_does_not_part_one() {
    // if (a < 19) p->f(p, 1); else p->f(p, 2); each as the last thing done
    let s = by_ads(&[
        0xe92d_4038,
        0xe350_0013,
        0xe1a0_0001,
        0xe591_2000,
        0x328d_d004,
        0xe282_c004,
        0xe3a0_2000,
        0x33a0_1001,
        0x38bd_4030,
        0x312f_ff1c,
        0x228d_d004,
        0x28bd_4030,
        0x23a0_1002,
        0x212f_ff1c,
    ]);
    assert!(s.contains("if (") && s.matches("return ").count() == 2, "{s}");
}

/// Where most of a choice's cases leave by one way out and what's in none of them by another.
#[test]
fn a_choice_behind_a_test_ends_where_the_choice_does() {
    let s = by_ads(&[
        0xe350_0003,
        0x908f_f100,
        0xea00_000a,
        0xea00_0002,
        0xea00_0003,
        0xea00_0004,
        0xea00_0004,
        0xe581_0000,
        0xea00_0002,
        0xe581_1004,
        0xea00_0000,
        0xe581_0008,
        0xe3a0_0001,
        0xe12f_ff1e,
        0xe3a0_0000,
        0xe12f_ff1e,
    ]);
    assert!(s.contains("switch (") && !s.contains("goto"), "{s}");
}

/// Half of what's given back may never have been set, and is given back all the same.
#[test]
fn half_a_result_nothing_set_is_given_back() {
    // struct { short a, b; } r; if (x) r.a = 1; r.b = 2; return r;
    let s = by_ads(&[0xe24d_d004, 0xe350_0000, 0x13a0_0001, 0x11cd_00b0, 0xe3a0_0002, 0xe1cd_00b2, 0xe59d_0000, 0xe28d_d004, 0xe12f_ff1e]);
    assert!(s.contains("return ") && !s.contains("void sub"), "{s}");
}

/// What else is worked out between the parts of a test leaves it one test.
#[test]
fn a_test_with_others_between_its_parts_is_one() {
    // if (a < lo && c < lo) return d; p[3] = c; return d + 1; with c and d read between
    let s = by_ads(&[0xe590_2004, 0xe151_0003, 0xe1a0_c842, 0xe590_2008, 0xb15c_0003, 0xa580_c00c, 0xe1a0_2842, 0xa282_0001, 0xb1a0_0002, 0xe12f_ff1e]);
    assert!(s.contains(" < ") && (s.contains("&&") || s.contains("||") || s.contains(">=")) && !s.contains("signed char c"), "{s}");
    // if (k == 40 || k == 30 || k == 19), and what both ways use read between
    let s = by_ads(&[0xe5d1_1004, 0xe592_0004, 0xe351_0028, 0x1351_001e, 0x1351_0013, 0x0582_0008, 0x1582_000c, 0x0280_0001, 0xe12f_ff1e]);
    assert!(s.matches("||").count() == 2 || s.matches("&&").count() == 2, "{s}");
}

/// Code a function goes on in may be before it in the file: it starts with its own all the same.
#[test]
fn what_is_gone_on_in_before_is_no_start() {
    // first: mov r1, #0; str r1, [r0, #8]; bx lr; second: ldr r1, [r0]; cmp r1, #255; beq first; bx lr
    let l = lifter("arm").expect("a processor");
    let mut file = laid("arm", false, &words(&[0xe3a0_1000, 0xe580_1008, 0xe12f_ff1e, 0xe590_1000, 0xe351_00ff, 0x0aff_fff9, 0xe12f_ff1e], false));
    file.functions[0] = Named { at: AT + 12, size: 16, name: "second".into(), local: false, shared: false };
    let language = Language { habits: Habits { rooms: true, elses_first: true, second_first: true, ..Habits::default() }, ..PLAIN };
    let s = Any::new(file, None, language, &l).expect("a convention").decompile(&l).remove(0).text.expect("a source");
    assert!(s.contains("255"), "{s}");
}

/// Bytes put together one by one: the sign of the third isn't in the fourth.
#[test]
fn a_byte_put_below_another_keeps_its_sign_to_itself() {
    // push {r3, lr}; ldr r3, [sp, #8]; strb r0, [sp]; strb r1, [sp, #1]; strb r2, [sp, #2]; strb r3, [sp, #3];
    // ldr r0, [sp]; bl f; pop {r3, lr}; bx lr
    let s = by_ads(&[0xe92d_4008, 0xe59d_3008, 0xe5cd_0000, 0xe5cd_1001, 0xe5cd_2002, 0xe5cd_3003, 0xe59d_0000, 0xeb00_1ff7, 0xe8bd_4008, 0xe12f_ff1e]);
    assert!(s.contains("(unsigned char)a3") && !s.contains("(signed char)a3") && !s.contains("(int)a3"), "{s}");
}

/// `subs; sbcs` and what follows on "less" compare two numbers of eight bytes.
#[test]
fn two_long_numbers_are_compared_as_one() {
    // ldmia r0, {r0, r1, r2, r3}; subs r0, r0, r2; sbcs r1, r1, r3; movge r0, #7; movlt r0, #9; bx lr
    let s = by_ads(&[0xe890_000f, 0xe050_0002, 0xe0d1_1003, 0xa3a0_0007, 0xb3a0_0009, 0xe12f_ff1e]);
    assert!(s.contains("long long") && (s.contains(" < ") || s.contains(" >= ")) && !s.contains("!="), "{s}");
}

/// A number of eight bytes shifted by each half is shifted once, with its sign.
#[test]
fn a_long_number_is_shifted_as_one() {
    // ldmia r0, {r0, r1}; mov r0, r0, lsr #14; orr r0, r0, r1, lsl #18; mov r1, r1, asr #14; bx lr
    let s = by_ads(&[0xe890_0003, 0xe1a0_0720, 0xe180_0901, 0xe1a0_1741, 0xe12f_ff1e]);
    assert!(s.contains("long long") && s.contains(">> 14") && !s.contains("<<") && !s.contains("unsigned"), "{s}");
}

/// A side with one number of its own, as `-b` has, is no half of a shifted one.
#[test]
fn a_negated_side_is_no_shifted_half() {
    // rsb r1, r1, #0; orr r0, r1, r0, lsr #3; bx lr
    let s = by_ads(&[0xe261_1000, 0xe181_01a0, 0xe12f_ff1e]);
    assert!(s.contains('-') && s.contains(">> 3"), "{s}");
}

/// What a callee leaves in the second register is no result: the call isn't written again for it.
#[test]
fn a_call_that_leaves_something_behind_is_made_once() {
    // push {r4, lr}; bl f; ldrb r0, [r0]; cmp r0, #5; movne r1, #3; moveq r1, #9; bl g; pop {r4, lr}; bx lr
    let s = by_ads(&[0xe92d_4010, 0xeb00_1ffd, 0xe5d0_0000, 0xe350_0005, 0x13a0_1003, 0x03a0_1009, 0xeb00_23f8, 0xe8bd_4010, 0xe12f_ff1e]);
    let calls = s.lines().filter(|l| l.starts_with(' ')).map(|l| l.matches("sub_00409000(").count()).sum::<usize>();
    assert_eq!(calls, 1, "{s}");
}

/// The same number set on each way isn't a variable that only one of them sets.
#[test]
fn a_number_each_way_sets_is_known_on_each() {
    // push {r4, lr}; cmp r0, #0; beq a; bl f; mov r4, #7; bl f; b out; a: bl g; mov r4, #7; bl g;
    // out: mov r0, r4; pop {r4, lr}; bx lr
    let code = [
        0xe92d_4010,
        0xe350_0000,
        0x0a00_0003,
        0xeb00_1ffb,
        0xe3a0_4007,
        0xeb00_1ff9,
        0xea00_0002,
        0xeb00_23f7,
        0xe3a0_4007,
        0xeb00_23f5,
        0xe1a0_0004,
        0xe8bd_4010,
        0xe12f_ff1e,
    ];
    let s = by_ads(&code);
    let (sets, back) = (s.matches("= 7;").count(), s.matches("return 7;").count());
    assert!(back > 0 && sets == 0 || sets == 2, "{s}");
}

/// Numbers put in registers a callee never touches are there after it: they're what's stored, not what it gave back.
#[test]
fn numbers_kept_past_a_callee_are_stored() {
    // push {r4, lr}; mov r4, r0; mov r1, #255; mov r2, #7; bl F; strb r1, [r4]; strb r2, [r4, #1]; pop {r4, lr}; bx lr;
    // F: ldr r0, [r0]; bx lr
    let code = [0xe92d_4010, 0xe1a0_4000, 0xe3a0_10ff, 0xe3a0_2007, 0xeb00_0003, 0xe5c4_1000, 0xe5c4_2001, 0xe8bd_4010, 0xe12f_ff1e, 0xe590_0000, 0xe12f_ff1e];
    let l = lifter("arm").expect("a processor");
    let mut file = laid("arm", false, &words(&code, false));
    file.functions[0].size = 36;
    file.functions.push(Named { at: AT + 36, size: 8, name: "g".into(), local: false, shared: false });
    let language = Language { habits: Habits { rooms: true, elses_first: true, second_first: true, ..Habits::default() }, ..PLAIN };
    let s = Any::new(file, None, language, &l).expect("a convention").decompile(&l).remove(0).text.expect("a source");
    assert!((s.contains("= 255;") || s.contains("= -1;")) && s.contains("= 7;"), "{s}");
}

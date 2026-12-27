//! Small programs as Visual C++ links them, written as machine code by hand: what one function's
//! code says of another only shows with both.

use craft_anything_decompile::image::{Image, Section};
use craft_anything_decompile::program::Program;
use craft_anything_decompile::shape::Shapes;
use craft_anything_decompile::{Studied, decompile};
use std::collections::{BTreeMap, BTreeSet, HashMap};

const AT: u32 = 0x0040_1000;
const DATA: u32 = 0x0040_9000;

/// Code put together piece by piece, each function on sixteen bytes.
#[derive(Default)]
struct Code {
    bytes: Vec<u8>,
    starts: BTreeSet<u32>,
}

impl Code {
    fn function(&mut self) -> u32 {
        while !self.bytes.len().is_multiple_of(16) {
            self.bytes.push(0x90);
        }
        let at = AT + self.bytes.len() as u32;
        self.starts.insert(at);
        at
    }

    fn put(&mut self, bytes: &[u8]) -> &mut Self {
        self.bytes.extend_from_slice(bytes);
        self
    }

    fn call(&mut self, to: u32) -> &mut Self {
        self.bytes.push(0xe8);
        let next = AT + self.bytes.len() as u32 + 4;
        self.bytes.extend_from_slice(&to.wrapping_sub(next).to_le_bytes());
        self
    }

    /// The source of one of the functions.
    fn source(&self, entry: u32) -> String {
        let size = self.bytes.len() as u32;
        let text = Section { name: ".text".into(), va: AT, size, offset: 0, raw: size, code: true, writable: false };
        let data = Section { name: ".data".into(), va: DATA, size: 256, offset: 0, raw: 0, code: false, writable: true };
        let image = Image { data: self.bytes.clone(), base: 0x0040_0000, sections: vec![text, data], ..Image::default() };
        let program = Program::new(image, &self.starts, BTreeMap::new());
        let shapes = Shapes::new(&program, &HashMap::new());
        let s = Studied { program, shapes, list: self.starts.iter().copied().collect() };
        decompile(&s, &[entry]).remove(0).1
    }
}

/// The line that says what a function takes and gives.
fn head(source: &str, entry: u32) -> String {
    let name = format!("sub_{entry:08x}(");
    source.lines().rfind(|l| !l.starts_with([' ', '/']) && !l.ends_with(';') && l.contains(&name)).unwrap_or_default().to_string()
}

/// `mov eax, 1; ret`
fn plain(c: &mut Code) -> u32 {
    let at = c.function();
    c.put(&[0xb8, 1, 0, 0, 0, 0xc3]);
    at
}

/// A last call with the function's own arguments is a jump, unless the function has more of them.
#[test]
fn a_last_call_that_is_no_jump_leaves_an_argument_unread() {
    let mut c = Code::default();
    let callee = c.function();
    // mov eax, [esp+4]; add eax, eax; ret
    c.put(&[0x8b, 0x44, 0x24, 0x04, 0x03, 0xc0, 0xc3]);
    let f = c.function();
    // mov eax, [esp+4]; push eax; call; add esp, 4; ret
    c.put(&[0x8b, 0x44, 0x24, 0x04, 0x50]).call(callee).put(&[0x83, 0xc4, 0x04, 0xc3]);
    let s = c.source(f);
    assert!(head(&s, f).contains("a2"), "{s}");
}

/// A member takes a fixed number of words, so there they are one structure.
#[test]
fn a_members_last_call_that_is_no_jump_passes_a_structure_on() {
    let mut c = Code::default();
    let callee = c.function();
    // mov eax, [esp+4]; add eax, [esp+8]; mov [ecx], eax; ret 8
    c.put(&[0x8b, 0x44, 0x24, 0x04, 0x03, 0x44, 0x24, 0x08, 0x89, 0x01, 0xc2, 0x08, 0x00]);
    let f = c.function();
    // mov eax, [esp+8]; mov edx, [esp+4]; push eax; push edx; call; ret 8
    c.put(&[0x8b, 0x44, 0x24, 0x08, 0x8b, 0x54, 0x24, 0x04, 0x50, 0x52]).call(callee).put(&[0xc2, 0x08, 0x00]);
    let s = c.source(f);
    assert!(head(&s, f).contains("S8 a)"), "{s}");
}

/// A byte read into a register after a call isn't what the call gave.
#[test]
fn a_byte_loaded_after_a_call_is_not_its_result() {
    let mut c = Code::default();
    let callee = c.function();
    // mov dword [ecx], 0; ret
    c.put(&[0xc7, 0x01, 0, 0, 0, 0, 0xc3]);
    c.function();
    // push esi; mov esi, ecx; call; mov al, [esi+4]; test al, al; je out; mov dword [esi+8], 1; out: pop esi; ret
    c.put(&[0x56, 0x8b, 0xf1]).call(callee).put(&[0x8a, 0x46, 0x04, 0x84, 0xc0, 0x74, 0x07, 0xc7, 0x46, 0x08, 1, 0, 0, 0, 0x5e, 0xc3]);
    let s = c.source(callee);
    assert!(head(&s, callee).starts_with("void "), "{s}");
}

/// What a comparison came to, in a register cleared for it, is a `bool`; a byte alone isn't.
#[test]
fn a_comparison_given_back_in_a_cleared_register_is_a_truth() {
    let mut c = Code::default();
    let whole = c.function();
    // mov eax, [ecx]; xor ecx, ecx; cmp eax, 12; setne cl; mov al, cl; ret
    c.put(&[0x8b, 0x01, 0x33, 0xc9, 0x83, 0xf8, 0x0c, 0x0f, 0x95, 0xc1, 0x8a, 0xc1, 0xc3]);
    let byte = c.function();
    // cmp dword [ecx], 12; sete al; ret
    c.put(&[0x83, 0x39, 0x0c, 0x0f, 0x94, 0xc0, 0xc3]);
    let user = c.function();
    // push esi; mov esi, ecx; call whole; test al, al; je out; mov ecx, esi; call byte; test al, al; je out; mov dword [esi], 0; out: pop esi; ret
    c.put(&[0x56, 0x8b, 0xf1]).call(whole).put(&[0x84, 0xc0, 0x74, 0x11, 0x8b, 0xce]).call(byte);
    c.put(&[0x84, 0xc0, 0x74, 0x06, 0xc7, 0x06, 0, 0, 0, 0, 0x5e, 0xc3]);
    assert!(head(&c.source(whole), whole).starts_with("bool "), "{}", c.source(whole));
    assert!(head(&c.source(byte), byte).starts_with("char "), "{}", c.source(byte));
    assert!(user > byte);
}

/// An object made where the call takes its argument from is an argument of a class, made by its
/// constructor, though the same stack was another call's before.
#[test]
fn an_object_made_among_the_arguments_is_passed_by_value() {
    let mut c = Code::default();
    let constructor = c.function();
    // mov eax, ecx; mov ecx, [esp+4]; mov [eax], ecx; ret 4
    c.put(&[0x8b, 0xc1, 0x8b, 0x4c, 0x24, 0x04, 0x89, 0x08, 0xc2, 0x04, 0x00]);
    let taker = c.function();
    // mov eax, [esp+4]; mov [ecx], eax; ret 4
    c.put(&[0x8b, 0x44, 0x24, 0x04, 0x89, 0x01, 0xc2, 0x04, 0x00]);
    let f = c.function();
    // push esi; mov esi, ecx; push 7; call taker; push ecx; mov ecx, esp; push 5; call constructor; mov ecx, esi; call taker; pop esi; ret
    c.put(&[0x56, 0x8b, 0xf1, 0x6a, 7]).call(taker).put(&[0x51, 0x8b, 0xcc, 0x6a, 5]).call(constructor).put(&[0x8b, 0xce]).call(taker).put(&[0x5e, 0xc3]);
    let s = c.source(f);
    assert!(s.contains(&format!("P_{constructor:08x}(5)")) && s.contains("(7)"), "{s}");
}

/// Where the code goes on with a copy of what it stored, the assignment is itself what's tested.
#[test]
fn a_count_tested_where_it_is_stored_is_assigned_there() {
    let mut c = Code::default();
    let gone = plain(&mut c);
    let f = c.function();
    // mov ecx, [ecx]; mov eax, [ecx]; dec eax; mov edx, eax; test edx, edx; mov [ecx], eax; jg out; call gone; out: ret
    c.put(&[0x8b, 0x09, 0x8b, 0x01, 0x48, 0x8b, 0xd0, 0x85, 0xd2, 0x89, 0x01, 0x7f, 0x05]).call(gone).put(&[0xc3]);
    let s = c.source(f);
    let test = s.lines().find(|l| l.trim_start().starts_with("if (")).unwrap_or_default();
    assert!(test.contains(" = ") && test.contains(" - 1)"), "{s}");
}

/// A structure is copied through pointers made for that; one the function goes on with was used for
/// a member at a time.
#[test]
fn a_pointer_that_is_given_back_was_not_made_for_the_copy() {
    let mut c = Code::default();
    let f = c.function();
    // mov eax, ecx; mov ecx, [esp+4]; mov edx, [ecx]; mov [eax], edx; mov edx, [ecx+4]; mov [eax+4], edx; mov ecx, [ecx+8]; mov [eax+8], ecx; ret 4
    c.put(&[0x8b, 0xc1, 0x8b, 0x4c, 0x24, 0x04, 0x8b, 0x11, 0x89, 0x10, 0x8b, 0x51, 0x04, 0x89, 0x50, 0x04, 0x8b, 0x49, 0x08, 0x89, 0x48, 0x08, 0xc2, 0x04, 0]);
    let s = c.source(f);
    assert!(!s.contains("S12") && s.matches("this->").count() >= 3, "{s}");
}

/// An instruction that reads a place has room for how far it is from a pointer, so an address worked
/// out before it was a pointer of its own.
#[test]
fn an_address_worked_out_before_it_is_used_is_a_pointer() {
    let mut c = Code::default();
    let gives = plain(&mut c);
    let f = c.function();
    // call gives; mov ecx, [esp+4]; add eax, 12; mov [eax], ecx; ret
    c.call(gives).put(&[0x8b, 0x4c, 0x24, 0x04, 0x83, 0xc0, 0x0c, 0x89, 0x08, 0xc3]);
    let s = c.source(f);
    let store = s.lines().find(|l| l.contains("= a1;")).unwrap_or_default();
    assert!(!store.contains("12") && !store.contains("field_c") && s.contains("12"), "{s}");
}

/// The bits of a whole number loaded as a fraction aren't the number turned into one.
#[test]
fn bits_loaded_as_a_fraction_are_not_converted() {
    let mut c = Code::default();
    let f = c.function();
    // push ecx; mov eax, [esp+8]; or eax, 3f800000h; mov [esp], eax; fld dword [esp]; pop ecx; ret
    c.put(&[0x51, 0x8b, 0x44, 0x24, 0x08, 0x0d, 0, 0, 0x80, 0x3f, 0x89, 0x04, 0x24, 0xd9, 0x04, 0x24, 0x59, 0xc3]);
    let s = c.source(f);
    assert!(s.contains("(float *)&") && !s.contains("(float)("), "{s}");
}

/// The look at whether a buffer was written past isn't in the source, and what it guards is an array
/// of characters: that's what makes the compiler guard it.
#[test]
fn a_guarded_buffer_is_an_array_of_characters() {
    let mut c = Code::default();
    let failed = plain(&mut c);
    let check = c.function();
    // cmp ecx, [DATA]; jne out; ret; out: jmp failed
    c.put(&[0x3b, 0x0d]).put(&DATA.to_le_bytes()).put(&[0x75, 0x01, 0xc3, 0xe9]);
    let next = AT + c.bytes.len() as u32 + 4;
    c.put(&failed.wrapping_sub(next).to_le_bytes());
    let fill = c.function();
    // mov eax, [esp+4]; mov byte [eax], 0; ret
    c.put(&[0x8b, 0x44, 0x24, 0x04, 0xc6, 0x00, 0x00, 0xc3]);
    let f = c.function();
    // sub esp, 20; mov eax, [DATA]; xor eax, [esp+20]; mov [esp+16], eax; lea eax, [esp]; push eax; call fill;
    // mov ecx, [esp+20]; add esp, 4; xor ecx, [esp+20]; call check; add esp, 20; ret
    c.put(&[0x83, 0xec, 20, 0xa1]).put(&DATA.to_le_bytes()).put(&[0x33, 0x44, 0x24, 20, 0x89, 0x44, 0x24, 16, 0x8d, 0x04, 0x24, 0x50]).call(fill);
    c.put(&[0x8b, 0x4c, 0x24, 20, 0x83, 0xc4, 4, 0x33, 0x4c, 0x24, 20]).call(check).put(&[0x83, 0xc4, 20, 0xc3]);
    let s = c.source(f);
    assert!(!s.contains(&format!("sub_{check:08x}")) && !s.contains(&format!("DAT_{DATA:08x}")) && s.contains("char o0["), "{s}");
}

/// What's on the floating-point stack at every return is what a function gives.
#[test]
fn a_function_that_leaves_a_fraction_gives_one() {
    let mut c = Code::default();
    let f = c.function();
    // fld dword [esp+4]; fmul dword [esp+8]; ret
    c.put(&[0xd9, 0x44, 0x24, 0x04, 0xd8, 0x4c, 0x24, 0x08, 0xc3]);
    let s = c.source(f);
    assert!(head(&s, f).starts_with("float ") && s.contains(" * "), "{s}");
}

/// A load after a call puts a number there; it doesn't take the call's.
#[test]
fn a_fraction_loaded_after_a_call_is_not_its_result() {
    let mut c = Code::default();
    let callee = c.function();
    // mov dword [ecx], 0; ret
    c.put(&[0xc7, 0x01, 0, 0, 0, 0, 0xc3]);
    c.function();
    // push esi; mov esi, ecx; call; fld dword [esi+4]; fstp dword [esi+8]; pop esi; ret
    c.put(&[0x56, 0x8b, 0xf1]).call(callee).put(&[0xd9, 0x46, 0x04, 0xd9, 0x5e, 0x08, 0x5e, 0xc3]);
    let s = c.source(callee);
    assert!(head(&s, callee).starts_with("void "), "{s}");
}

/// What's only handed on shows nothing of its kind; how the callee uses it does.
#[test]
fn an_argument_used_as_a_fraction_is_passed_as_one() {
    let mut c = Code::default();
    let callee = c.function();
    // fld dword [esp+4]; fmul dword [ecx]; fstp dword [ecx]; ret 4
    c.put(&[0xd9, 0x44, 0x24, 0x04, 0xd8, 0x09, 0xd9, 0x19, 0xc2, 0x04, 0x00]);
    let f = c.function();
    // push esi; mov esi, ecx; mov eax, [esi+8]; push eax; call; mov dword [esi], 1; pop esi; ret
    c.put(&[0x56, 0x8b, 0xf1, 0x8b, 0x46, 0x08, 0x50]).call(callee).put(&[0xc7, 0x06, 1, 0, 0, 0, 0x5e, 0xc3]);
    let s = c.source(f);
    assert!(s.contains(&format!("sub_{callee:08x}(float)")), "{s}");
}

/// Arguments are worked out from the last to the first, so one read before those after it was in a
/// variable.
#[test]
fn an_argument_read_before_those_after_it_was_a_variable() {
    let mut c = Code::default();
    let callee = c.function();
    // mov eax, [esp+4]; add eax, [esp+8]; ret
    c.put(&[0x8b, 0x44, 0x24, 0x04, 0x03, 0x44, 0x24, 0x08, 0xc3]);
    let (early, late) = (c.function(), DATA + 4);
    // mov edx, [DATA]; mov eax, [esp+4]; push eax; push edx; call; add esp, 8; ret
    c.put(&[0x8b, 0x15]).put(&DATA.to_le_bytes()).put(&[0x8b, 0x44, 0x24, 0x04, 0x50, 0x52]).call(callee).put(&[0x83, 0xc4, 0x08, 0xc3]);
    let inline = c.function();
    // mov eax, [esp+4]; push eax; mov edx, [DATA+4]; push edx; call; add esp, 8; ret
    c.put(&[0x8b, 0x44, 0x24, 0x04, 0x50, 0x8b, 0x15]).put(&late.to_le_bytes()).put(&[0x52]).call(callee).put(&[0x83, 0xc4, 0x08, 0xc3]);
    let call = |e: u32| {
        let s = c.source(e);
        s.lines().rfind(|l| l.contains(&format!("sub_{callee:08x}("))).unwrap_or_default().to_string()
    };
    assert!(!call(early).contains("DAT_") && call(inline).contains("DAT_"), "{}\n{}", call(early), call(inline));
}

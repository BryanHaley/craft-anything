//! Small programs as Visual C++ links them, written as machine code by hand: what one function's
//! code says of another only shows with both.

use craft_anything_decompile::image::{Image, Import, Section};
use craft_anything_decompile::program::{ExceptionTable, Program};
use craft_anything_decompile::reach::{ECX, Export, Module};
use craft_anything_decompile::shape::{Gives, Shapes};
use craft_anything_decompile::{Studied, decompile};
use std::collections::{BTreeMap, BTreeSet, HashMap};

const AT: u32 = 0x0040_1000;
const DATA: u32 = 0x0040_9000;

/// Code put together piece by piece, each function on sixteen bytes.
#[derive(Default)]
struct Code {
    bytes: Vec<u8>,
    starts: BTreeSet<u32>,
    /// By the slot each one's address is in.
    imports: BTreeMap<u32, Import>,
    modules: Vec<Module>,
    /// What the data starts with.
    data: Vec<u8>,
    /// What cleans up when something is thrown, by the handler a function's frame has.
    guards: BTreeMap<u32, ExceptionTable>,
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

    /// `name` from a library file, at the start of the data.
    fn import(&mut self, name: &str) {
        self.imports.insert(DATA, Import { library: "Engine.dll".into(), name: name.into() });
    }

    /// The source of one of the functions.
    fn source(&self, entry: u32) -> String {
        let size = self.bytes.len() as u32;
        let text = Section { name: ".text".into(), va: AT, size, offset: 0, raw: size, code: true, writable: false };
        let data = Section { name: ".data".into(), va: DATA, size: 256, offset: size, raw: self.data.len() as u32, code: false, writable: true };
        let image = Image {
            data: [&self.bytes[..], &self.data].concat(),
            base: 0x0040_0000,
            sections: vec![text, data],
            imports: self.imports.clone(),
            ..Image::default()
        };
        let mut program = Program::new(image, &self.starts, BTreeMap::new());
        program.exceptions.extend(self.guards.iter().map(|(k, t)| (*k, t.clone())));
        let shapes = Shapes::beside(&program, &HashMap::new(), &self.modules);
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

/// What a callee goes into is one object, though the caller uses a part of it by itself.
#[test]
fn a_local_goes_as_far_as_a_callee_goes_into_it() {
    let mut c = Code::default();
    let deep = c.function();
    // mov dword [ecx], 0; mov dword [ecx+4], 0; mov dword [ecx+8], 0; ret
    c.put(&[0xc7, 0x01, 0, 0, 0, 0, 0xc7, 0x41, 4, 0, 0, 0, 0, 0xc7, 0x41, 8, 0, 0, 0, 0, 0xc3]);
    let through = c.function();
    // jmp deep
    c.put(&[0xe9]);
    let next = AT + c.bytes.len() as u32 + 4;
    c.put(&deep.wrapping_sub(next).to_le_bytes());
    let f = c.function();
    // sub esp, 12; mov dword [esp+4], 5; lea ecx, [esp]; call through; mov eax, [esp+4]; add esp, 12; ret
    c.put(&[0x83, 0xec, 12, 0xc7, 0x44, 0x24, 4, 5, 0, 0, 0, 0x8d, 0x0c, 0x24]).call(through).put(&[0x8b, 0x44, 0x24, 4, 0x83, 0xc4, 12, 0xc3]);
    let s = c.source(f);
    let store = s.lines().find(|l| l.contains("= 5;")).unwrap_or_default();
    assert!(store.contains("o0") && !s.contains("o1"), "{s}");
}

/// The library file a program comes with says what a function from it gives, and how far it goes.
#[test]
fn a_library_file_says_what_its_functions_do() {
    let mut c = Code::default();
    c.import("@Length@4");
    let f = c.function();
    // sub esp, 12; mov dword [esp+4], 5; lea ecx, [esp]; call [DATA]; mov eax, [esp+4]; mov [DATA+8], eax; fstp dword [DATA+4]; add esp, 12; ret
    c.put(&[0x83, 0xec, 12, 0xc7, 0x44, 0x24, 4, 5, 0, 0, 0, 0x8d, 0x0c, 0x24, 0xff, 0x15]).put(&DATA.to_le_bytes());
    c.put(&[0x8b, 0x44, 0x24, 4, 0xa3]).put(&(DATA + 8).to_le_bytes()).put(&[0xd9, 0x1d]).put(&(DATA + 4).to_le_bytes()).put(&[0x83, 0xc4, 12, 0xc3]);
    let alone = c.source(f);
    let export = Export { reach: BTreeMap::from([(ECX, 12)]), fraction: Some(Gives::Float), pops: 0 };
    c.modules.push(Module { name: "engine.dll".into(), exports: BTreeMap::from([("@Length@4".into(), export)]) });
    let s = c.source(f);
    let store = |s: &str| s.lines().find(|l| l.contains("= 5;")).unwrap_or_default().to_string();
    assert!(s.contains("float __fastcall Length") && !alone.contains("float __fastcall Length"), "{alone}\n{s}");
    assert!(store(&s).contains("o0") && !store(&alone).contains("o0"), "{alone}\n{s}");
}

/// The compiler looks an import's address up once for several calls.
#[test]
fn a_call_through_a_register_with_an_imports_address_is_of_the_import() {
    let mut c = Code::default();
    c.import("_Sound@4");
    let f = c.function();
    // push esi; mov esi, [DATA]; push 1; call esi; push 2; call esi; pop esi; ret
    c.put(&[0x56, 0x8b, 0x35]).put(&DATA.to_le_bytes()).put(&[0x6a, 1, 0xff, 0xd6, 0x6a, 2, 0xff, 0xd6, 0x5e, 0xc3]);
    let s = c.source(f);
    assert!(s.contains("Sound(1)") && s.contains("Sound(2)"), "{s}");
}

/// What the compiler knows a callee leaves alone it keeps there.
#[test]
fn a_register_a_callee_leaves_alone_has_its_value_after_the_call() {
    let mut c = Code::default();
    let callee = c.function();
    // inc dword [DATA]; ret
    c.put(&[0xff, 0x05]).put(&DATA.to_le_bytes()).put(&[0xc3]);
    let f = c.function();
    // call; mov dword [ecx+4], 1; ret
    c.call(callee).put(&[0xc7, 0x41, 4, 1, 0, 0, 0, 0xc3]);
    let s = c.source(f);
    assert!(s.contains("this->field_4 = 1;"), "{s}");
}

/// A fraction that's there on one way out only isn't what a function gives.
#[test]
fn a_fraction_on_one_way_out_is_not_a_result() {
    let mut c = Code::default();
    let f = c.function();
    // mov eax, [esp+4]; test eax, eax; je out; fld dword [esp+8]; fstp dword [eax]; out: ret
    c.put(&[0x8b, 0x44, 0x24, 4, 0x85, 0xc0, 0x74, 6, 0xd9, 0x44, 0x24, 8, 0xd9, 0x18, 0xc3]);
    let s = c.source(f);
    assert!(!head(&s, f).starts_with("float "), "{s}");
}

/// A helper takes its numbers where no argument is, so it has to be known; the compiler's own
/// library has its code.
#[test]
fn a_helper_is_found_in_the_compilers_library() -> std::io::Result<()> {
    let code: Vec<u8> = (1..=40).collect();
    let mut object = vec![0x4c, 0x01, 1, 0, 0, 0, 0, 0];
    let (raw, links) = (60u32, 100u32);
    object.extend((links + 10).to_le_bytes());
    object.extend([1, 0, 0, 0, 0, 0, 0, 0]);
    // The section: its name, two sizes in memory, the size, where it is, where its links are, how many.
    object.extend([0; 16]);
    [40, raw, links, 0, 1, 0].iter().for_each(|n: &u32| object.extend(n.to_le_bytes()));
    object.extend(&code);
    object.extend([8, 0, 0, 0, 0, 0, 0, 0, 6, 0]);
    object.extend(b"__CIpow\0");
    object.extend([0, 0, 0, 0, 1, 0, 0x20, 0, 2, 0]);
    let mut library = b"!<arch>\n".to_vec();
    library.extend([b' '; 60]);
    library.extend(1u32.to_be_bytes());
    library.extend(84u32.to_be_bytes());
    library.extend(b"__CIpow\0");
    library.extend([b' '; 60]);
    library.extend(&object);
    let folder = std::env::temp_dir().join(format!("craft-helper-{}", std::process::id()));
    std::fs::create_dir_all(&folder)?;
    std::fs::write(folder.join("libc.lib"), &library)?;
    let found = craft_anything_decompile::facts::helper_code(std::slice::from_ref(&folder));
    std::fs::remove_dir_all(&folder)?;
    let [(name, found)] = &found[..] else { panic!("{found:?}") };
    let filled: Vec<usize> = found.iter().enumerate().filter(|b| b.1.is_none()).map(|b| b.0).collect();
    assert!(*name == "__CIpow" && filled == [8, 9, 10, 11], "{found:?}");
    Ok(())
}

/// Bringing a structure's words together doesn't take what was read before something was stored
/// there past that.
#[test]
fn a_load_stays_before_the_store_that_changes_it() {
    let mut c = Code::default();
    let f = c.function();
    // mov eax, [ecx+8]; mov edx, [esp+4]; mov [ecx+8], edx; mov [ecx+12], eax; lea eax, [ecx+64]; add ecx, 32;
    c.put(&[0x8b, 0x41, 8, 0x8b, 0x54, 0x24, 4, 0x89, 0x51, 8, 0x89, 0x41, 12, 0x8d, 0x41, 64, 0x83, 0xc1, 32]);
    // mov edx, [eax]; mov [ecx], edx; mov edx, [eax+4]; mov [ecx+4], edx; mov eax, [eax+8]; mov [ecx+8], eax; ret 4
    c.put(&[0x8b, 0x10, 0x89, 0x11, 0x8b, 0x50, 4, 0x89, 0x51, 4, 0x8b, 0x40, 8, 0x89, 0x41, 8, 0xc2, 4, 0]);
    let s = c.source(f);
    let changes = s.find("field_8 = ").unwrap_or(usize::MAX);
    let reads = s.find("= this->field_8;").unwrap_or(usize::MAX);
    assert!(s.contains("S12") && reads < changes, "{s}");
}

/// A register's old value is kept to be had back; one that's only pushed is an argument, and came
/// from the caller.
#[test]
fn a_pushed_register_nobody_puts_back_is_an_argument() {
    let mut c = Code::default();
    c.import("_Send@4");
    let f = c.function();
    // push ebp; mov ebp, [DATA]; push ebx; call ebp; push ebx; call ebp; pop ebp; ret
    c.put(&[0x55, 0x8b, 0x2d]).put(&DATA.to_le_bytes()).put(&[0x53, 0xff, 0xd5, 0x53, 0xff, 0xd5, 0x5d, 0xc3]);
    let s = c.source(f);
    assert!(s.matches("Send(a1)").count() == 2, "{s}");
}

/// A word pushed for a later call isn't the one's in between, though that's all there is to see at it.
#[test]
fn a_word_pushed_for_a_later_call_is_left_for_it() {
    let mut c = Code::default();
    let outer = c.function();
    // mov eax, [esp+4]; add eax, [esp+8]; ret
    c.put(&[0x8b, 0x44, 0x24, 4, 0x03, 0x44, 0x24, 8, 0xc3]);
    let f = c.function();
    // sub esp, 8; push esi; mov esi, ecx; mov eax, [esp+16]; push eax; mov ecx, [esi]; mov edx, [ecx]; call [edx+4]; push eax; call outer; add esp, 8; pop esi; add esp, 8; ret 4
    c.put(&[0x83, 0xec, 8, 0x56, 0x8b, 0xf1, 0x8b, 0x44, 0x24, 16, 0x50, 0x8b, 0x0e, 0x8b, 0x11, 0xff, 0x52, 4, 0x50]).call(outer);
    c.put(&[0x83, 0xc4, 8, 0x5e, 0x83, 0xc4, 8, 0xc2, 4, 0]);
    let s = c.source(f);
    assert!(s.contains("->call()"), "{s}");
}

/// Numbers of a local moved through registers for whole numbers are a structure being copied, also
/// where the compiler put other work in between.
#[test]
fn a_local_copied_word_by_word_is_a_structure() {
    let mut c = Code::default();
    let f = c.function();
    // sub esp, 12; mov eax, [esp+20]; mov ecx, [eax]; mov edx, [eax+4]; mov eax, [eax+8]; mov [esp+4], edx; fld dword [esp+4];
    c.put(&[0x83, 0xec, 12, 0x8b, 0x44, 0x24, 20, 0x8b, 0x08, 0x8b, 0x50, 4, 0x8b, 0x40, 8, 0x89, 0x54, 0x24, 4, 0xd9, 0x44, 0x24, 4]);
    // mov [esp], ecx; mov [esp+8], eax; fmul dword [esp]; mov eax, [esp+16]; mov ecx, eax; fstp dword [esp+4];
    c.put(&[0x89, 0x0c, 0x24, 0x89, 0x44, 0x24, 8, 0xd8, 0x0c, 0x24, 0x8b, 0x44, 0x24, 16, 0x8b, 0xc8, 0xd9, 0x5c, 0x24, 4]);
    // mov edx, [esp]; mov [ecx], edx; mov edx, [esp+4]; mov [ecx+4], edx; mov edx, [esp+8]; mov [ecx+8], edx; add esp, 12; ret
    c.put(&[0x8b, 0x14, 0x24, 0x89, 0x11, 0x8b, 0x54, 0x24, 4, 0x89, 0x51, 4, 0x8b, 0x54, 0x24, 8, 0x89, 0x51, 8, 0x83, 0xc4, 12, 0xc3]);
    let s = c.source(f);
    assert!(s.matches("*(S12 *)").count() == 4 && !s.contains("o1"), "{s}");
}

/// A number without a sign is made a fraction in two steps, which is one conversion.
#[test]
fn two_to_the_32_added_below_nothing_is_a_conversion_from_unsigned() {
    let mut c = Code { data: 0x4f80_0000u32.to_le_bytes().to_vec(), ..Code::default() };
    let f = c.function();
    // fild dword [esp+4]; mov eax, [esp+4]; test eax, eax; jge out; fadd dword [DATA]; out: ret
    c.put(&[0xdb, 0x44, 0x24, 4, 0x8b, 0x44, 0x24, 4, 0x85, 0xc0, 0x7d, 6, 0xd8, 0x05]).put(&DATA.to_le_bytes()).put(&[0xc3]);
    let s = c.source(f);
    assert!(s.contains("(unsigned int)") && !s.contains("if ("), "{s}");
}

/// Words pushed for several later calls are each left for theirs.
#[test]
fn calls_in_between_leave_what_each_later_one_takes() {
    let mut c = Code::default();
    let up = c.function();
    // mov eax, [esp+4]; mov ecx, [ecx+4]; mov [eax], ecx; ret 4
    c.put(&[0x8b, 0x44, 0x24, 4, 0x8b, 0x49, 4, 0x89, 0x08, 0xc2, 4, 0]);
    let scaled = c.function();
    // mov eax, [esp+4]; add eax, [esp+8]; ret
    c.put(&[0x8b, 0x44, 0x24, 4, 0x03, 0x44, 0x24, 8, 0xc3]);
    let f = c.function();
    // push ecx; push esi; mov esi, ecx; push 5; lea eax, [esp+8]; push eax; mov edx, [esi]; mov ecx, esi; call [edx+8];
    c.put(&[0x51, 0x56, 0x8b, 0xf1, 0x6a, 5, 0x8d, 0x44, 0x24, 8, 0x50, 0x8b, 0x16, 0x8b, 0xce, 0xff, 0x52, 8]);
    // mov ecx, eax; call up; push eax; call scaled; add esp, 8; pop esi; pop ecx; ret
    c.put(&[0x8b, 0xc8]).call(up).put(&[0x50]).call(scaled).put(&[0x83, 0xc4, 8, 0x5e, 0x59, 0xc3]);
    let s = c.source(f);
    assert!(s.contains("->call()") && s.contains(", 5)"), "{s}");
}

/// The loops the compiler writes for `strcpy` and `strcat` are those again.
#[test]
fn loops_over_the_bytes_of_strings_are_calls_again() {
    let mut c = Code::default();
    let f = c.function();
    // mov eax, [esp+8]; mov edx, [esp+4]; sub edx, eax;
    c.put(&[0x8b, 0x44, 0x24, 8, 0x8b, 0x54, 0x24, 4, 0x2b, 0xd0]);
    // l: mov cl, [eax]; mov [edx+eax], cl; inc eax; test cl, cl; jne l; ret
    c.put(&[0x8a, 0x08, 0x88, 0x0c, 0x02, 0x40, 0x84, 0xc9, 0x75, 0xf6, 0xc3]);
    let s = c.source(f);
    assert!(s.contains("strcpy((char *)a1") && !s.contains("while"), "{s}");

    let mut c = Code { data: b"ab\0".to_vec(), ..Code::default() };
    let f = c.function();
    // mov ecx, [esp+4]; push edi; mov edi, ecx; dec edi; l: mov al, [edi+1]; inc edi; test al, al; jne l;
    c.put(&[0x8b, 0x4c, 0x24, 4, 0x57, 0x8b, 0xf9, 0x4f, 0x8a, 0x47, 1, 0x47, 0x84, 0xc0, 0x75, 0xf8]);
    // mov ax, [DATA]; mov [edi], ax; mov al, [DATA+2]; mov [edi+2], al; mov eax, 1; pop edi; ret
    c.put(&[0x66, 0xa1])
        .put(&DATA.to_le_bytes())
        .put(&[0x66, 0x89, 0x07, 0xa0])
        .put(&(DATA + 2).to_le_bytes())
        .put(&[0x88, 0x47, 2, 0xb8, 1, 0, 0, 0, 0x5f, 0xc3]);
    let s = c.source(f);
    assert!(s.contains("strcat((char *)a1") && !s.contains("for ("), "{s}");
}

/// Arguments made before an object the call works on: all of it is one expression.
#[test]
fn what_was_made_before_the_object_is_passed_to_its_call() {
    let mut c = Code::default();
    let make = c.function();
    // mov eax, [esp+4]; mov dword [eax], 7; ret
    c.put(&[0x8b, 0x44, 0x24, 4, 0xc7, 0x00, 7, 0, 0, 0, 0xc3]);
    let made = c.function();
    // mov eax, ecx; mov dword [ecx], 3; ret
    c.put(&[0x8b, 0xc1, 0xc7, 0x01, 3, 0, 0, 0, 0xc3]);
    let gone = c.function();
    // mov dword [ecx], 0; ret
    c.put(&[0xc7, 0x01, 0, 0, 0, 0, 0xc3]);
    let take = c.function();
    // mov eax, [esp+4]; add [ecx], eax; ret 4
    c.put(&[0x8b, 0x44, 0x24, 4, 0x01, 0x01, 0xc2, 4, 0]);
    // What ends it when something is thrown: lea ecx, [ebp-0x10]; jmp gone
    let end = c.function();
    c.put(&[0x8d, 0x4d, 0xf0, 0xe9]);
    let next = AT + c.bytes.len() as u32 + 4;
    c.put(&gone.wrapping_sub(next).to_le_bytes());
    c.starts.remove(&end);
    let f = c.function();
    c.guards.insert(f, ExceptionTable { unwind: vec![(-1, end)], ..ExceptionTable::default() });
    // push -1; push f; mov eax, fs:[0]; push eax; mov fs:[0], esp;
    c.put(&[0x6a, 0xff, 0x68]).put(&f.to_le_bytes()).put(&[0x64, 0xa1, 0, 0, 0, 0, 0x50, 0x64, 0x89, 0x25, 0, 0, 0, 0]);
    // push ecx; push ecx; mov eax, esp; push eax; call make; add esp, 4; lea ecx, [esp+4]; call made;
    c.put(&[0x51, 0x51, 0x8b, 0xc4, 0x50]).call(make).put(&[0x83, 0xc4, 4, 0x8d, 0x4c, 0x24, 4]).call(made);
    // lea ecx, [esp+4]; mov dword [esp+0x10], 0; call take; lea ecx, [esp]; mov dword [esp+0xc], -1; call gone;
    c.put(&[0x8d, 0x4c, 0x24, 4, 0xc7, 0x44, 0x24, 0x10, 0, 0, 0, 0]).call(take);
    c.put(&[0x8d, 0x0c, 0x24, 0xc7, 0x44, 0x24, 0x0c, 0xff, 0xff, 0xff, 0xff]).call(gone);
    // mov ecx, [esp+4]; mov fs:[0], ecx; add esp, 0x10; ret
    c.put(&[0x8b, 0x4c, 0x24, 4, 0x64, 0x89, 0x0d, 0, 0, 0, 0, 0x83, 0xc4, 0x10, 0xc3]);
    let s = c.source(f);
    assert!(s.contains(").at()"), "{s}");
}

/// A function only tables have the address of gives back where it was told to put an object.
#[test]
fn where_an_object_is_put_is_given_back() {
    let mut c = Code::default();
    let f = c.function();
    // push esi; mov eax, [esp+8]; mov edx, eax; mov esi, [ecx+8]; mov [edx], esi; mov ecx, [ecx+12]; mov [edx+4], ecx; pop esi; ret 4
    c.put(&[0x56, 0x8b, 0x44, 0x24, 8, 0x8b, 0xd0, 0x8b, 0x71, 8, 0x89, 0x32, 0x8b, 0x49, 12, 0x89, 0x4a, 4, 0x5e, 0xc2, 4, 0]);
    let s = c.source(f);
    assert!(s.contains("return "), "{s}");
}

/// What a library's own function takes off the stack says which arguments aren't in registers.
#[test]
fn a_fraction_takes_no_register() {
    let mut c = Code::default();
    c.import("@scale@8");
    let export = Export { pops: 4, ..Export::default() };
    c.modules.push(Module { name: "engine.dll".into(), exports: BTreeMap::from([("@scale@8".to_string(), export)]) });
    let f = c.function();
    // mov eax, [esp+4]; push eax; call [DATA]; ret
    c.put(&[0x8b, 0x44, 0x24, 4, 0x50, 0xff, 0x15]).put(&DATA.to_le_bytes()).put(&[0xc3]);
    let s = c.source(f);
    assert!(s.contains("scale(int, float)"), "{s}");
}

/// A function that has the address of its last argument, and is given more, takes any number.
#[test]
fn an_argument_whose_address_leads_to_more_is_the_last_named_one() {
    let mut c = Code::default();
    let f = c.function();
    // mov eax, [esp+4]; lea ecx, [esp+8]; mov [eax], ecx; mov edx, [esp+8]; mov [eax+4], edx; ret
    c.put(&[0x8b, 0x44, 0x24, 4, 0x8d, 0x4c, 0x24, 8, 0x89, 0x08, 0x8b, 0x54, 0x24, 8, 0x89, 0x50, 4, 0xc3]);
    c.function();
    // push 3; push 2; push 1; push DATA; call f; add esp, 16; ret
    c.put(&[0x6a, 3, 0x6a, 2, 0x6a, 1, 0x68]).put(&DATA.to_le_bytes()).call(f).put(&[0x83, 0xc4, 16, 0xc3]);
    let s = c.source(f);
    assert!(head(&s, f).contains("...") && s.contains("(&a1 + 1)"), "{s}");
}

/// What's written through a pointer to one of two locals is in both of them.
#[test]
fn a_pointer_to_either_of_two_locals_says_how_big_both_are() {
    let mut c = Code::default();
    let f = c.function();
    // sub esp, 0x20; mov dword [esp+4], 0; lea ecx, [esp]; cmp dword [esp+0x24], 0; jne l; lea ecx, [esp+0x10];
    c.put(&[0x83, 0xec, 0x20, 0xc7, 0x44, 0x24, 4, 0, 0, 0, 0, 0x8d, 0x0c, 0x24, 0x83, 0x7c, 0x24, 0x24, 0, 0x75, 4, 0x8d, 0x4c, 0x24, 0x10]);
    // l: mov dword [ecx], 1; mov dword [ecx+4], 2; mov eax, [esp+4]; add esp, 0x20; ret
    c.put(&[0xc7, 0x01, 1, 0, 0, 0, 0xc7, 0x41, 4, 2, 0, 0, 0, 0x8b, 0x44, 0x24, 4, 0x83, 0xc4, 0x20, 0xc3]);
    let s = c.source(f);
    assert!(!s.contains("return 0;"), "{s}");
}

/// A call isn't written after something it fills has been read.
#[test]
fn what_a_call_fills_is_read_after_it() {
    let mut c = Code::default();
    let fill = c.function();
    // mov eax, [esp+4]; mov ecx, [DATA]; mov [eax], ecx; mov eax, [DATA+4]; ret
    c.put(&[0x8b, 0x44, 0x24, 4, 0x8b, 0x0d]).put(&DATA.to_le_bytes()).put(&[0x89, 0x08, 0xa1]).put(&(DATA + 4).to_le_bytes()).put(&[0xc3]);
    let f = c.function();
    // push ecx; push ebx; push esi; push edi; lea eax, [esp+12]; push eax; call fill; mov esi, [eax]; mov eax, [esp+16]; add esp, 4;
    c.put(&[0x51, 0x53, 0x56, 0x57, 0x8d, 0x44, 0x24, 12, 0x50]).call(fill).put(&[0x8b, 0x30, 0x8b, 0x44, 0x24, 16, 0x83, 0xc4, 4]);
    // add esi, 12; xor edx, edx; mov edi, DATA; mov ecx, 7; repe cmpsb; setne bl;
    c.put(&[0x83, 0xc6, 12, 0x33, 0xd2, 0xbf]).put(&DATA.to_le_bytes()).put(&[0xb9, 7, 0, 0, 0, 0xf3, 0xa6, 0x0f, 0x95, 0xc3]);
    // cmp eax, 6; je l; dec dword [eax]; l: test bl, bl; je out; mov dword [DATA+8], 1; out: pop edi; pop esi; pop ebx; pop ecx; ret
    c.put(&[0x83, 0xf8, 6, 0x74, 2, 0xff, 0x08, 0x84, 0xdb, 0x74, 10, 0xc7, 0x05])
        .put(&(DATA + 8).to_le_bytes())
        .put(&[1, 0, 0, 0, 0x5f, 0x5e, 0x5b, 0x59, 0xc3]);
    let s = c.source(f);
    let body = &s[s.find(&head(&s, f)).unwrap_or_default()..];
    let call = body.find(&format!("sub_{fill:08x}(")).unwrap_or(usize::MAX);
    let read = body.find("= o0").or_else(|| body.find("&o0);")).unwrap_or(usize::MAX);
    assert!(call < read, "{s}");
}

/// Where a function goes on after a `catch` body is a part of it, and no function it calls.
#[test]
fn what_follows_a_catch_is_the_same_function() {
    let mut c = Code::default();
    let f = c.function();
    // mov dword [DATA], 1; jmp on; (the body:) mov eax, on; ret
    c.put(&[0xc7, 0x05]).put(&DATA.to_le_bytes()).put(&[1, 0, 0, 0, 0xeb, 6]);
    let on = AT + c.bytes.len() as u32 + 6;
    c.put(&[0xb8]).put(&on.to_le_bytes()).put(&[0xc3]);
    // on: mov dword [DATA+4], 2; ret
    c.starts.insert(on);
    c.put(&[0xc7, 0x05]).put(&(DATA + 4).to_le_bytes()).put(&[2, 0, 0, 0, 0xc3]);
    let s = c.source(f);
    assert!(!s.contains(&format!("sub_{on:08x}")) && s.contains("= 2;"), "{s}");
}

/// A fraction put away in four bytes is a `float`, though the one in the register is used too.
#[test]
fn a_fraction_kept_in_four_bytes_is_a_short_one() {
    let mut c = Code { data: 0.3f64.to_le_bytes().to_vec(), ..Code::default() };
    let f = c.function();
    // push ecx; fld [esp+8]; fmul qword [DATA]; fst [esp]; fmul st, st; fadd [esp]; pop ecx; ret
    c.put(&[0x51, 0xd9, 0x44, 0x24, 8, 0xdc, 0x0d]).put(&DATA.to_le_bytes()).put(&[0xd9, 0x14, 0x24, 0xd8, 0xc8, 0xd8, 0x04, 0x24, 0x59, 0xc3]);
    let s = c.source(f);
    assert!(!s.contains("    double "), "{s}");
}

/// Words left of the arguments of earlier calls are the room for an object the next one takes.
#[test]
fn words_left_after_a_clean_up_are_room_for_an_object() {
    let mut c = Code::default();
    let add = c.function();
    // mov eax, [esp+4]; add eax, [esp+8]; add eax, [esp+12]; ret
    c.put(&[0x8b, 0x44, 0x24, 4, 0x03, 0x44, 0x24, 8, 0x03, 0x44, 0x24, 12, 0xc3]);
    let f = c.function();
    // push esi; mov esi, ecx; push 1; push 2; push 3; call add; push 4; push 5; push eax; call add; add esp, 12;
    c.put(&[0x56, 0x8b, 0xf1, 0x6a, 1, 0x6a, 2, 0x6a, 3]).call(add).put(&[0x6a, 4, 0x6a, 5, 0x50]).call(add).put(&[0x83, 0xc4, 12]);
    // mov ecx, esp; mov [ecx], eax; mov dword [ecx+4], 7; mov dword [ecx+8], 8; mov eax, [esi]; mov ecx, esi; call [eax+20]; pop esi; ret
    c.put(&[0x8b, 0xcc, 0x89, 0x01, 0xc7, 0x41, 4, 7, 0, 0, 0, 0xc7, 0x41, 8, 8, 0, 0, 0, 0x8b, 0x06, 0x8b, 0xce, 0xff, 0x50, 20, 0x5e, 0xc3]);
    let s = c.source(f);
    assert!(!s.contains("->call()"), "{s}");
}

/// The base an object shares with others is its last part, though it's called with its own address.
#[test]
fn an_object_goes_on_to_the_base_it_shares() {
    let mut c = Code::default();
    let make = c.function();
    // mov dword [ecx], DATA; mov eax, ecx; ret
    c.put(&[0xc7, 0x01]).put(&DATA.to_le_bytes()).put(&[0x8b, 0xc1, 0xc3]);
    let gone = c.function();
    // mov dword [ecx], 0; ret
    c.put(&[0xc7, 0x01, 0, 0, 0, 0, 0xc3]);
    let f = c.function();
    // sub esp, 0x40; lea ecx, [esp]; call make; mov eax, [esp]; mov eax, [eax+4]; mov al, [esp+eax+8]; mov [DATA+32], al;
    c.put(&[0x83, 0xec, 0x40, 0x8d, 0x0c, 0x24]).call(make).put(&[0x8b, 0x04, 0x24, 0x8b, 0x40, 4, 0x8a, 0x44, 0x04, 8, 0xa2]).put(&(DATA + 32).to_le_bytes());
    // lea ecx, [esp+0x20]; call gone; add esp, 0x40; ret
    c.put(&[0x8d, 0x4c, 0x24, 0x20]).call(gone).put(&[0x83, 0xc4, 0x40, 0xc3]);
    let s = c.source(f);
    assert!(s.contains("&o0 + 32") && !s.contains("o1"), "{s}");
}

/// A number at an odd place is a part of the packed structure before it.
#[test]
fn a_number_at_an_odd_place_is_in_the_object_before_it() {
    let mut c = Code::default();
    let f = c.function();
    // sub esp, 0x10; mov byte [esp+2], 7; mov dword [esp+3], 1; lea eax, [esp]; mov edx, [ecx]; push eax; call [edx+8]; add esp, 0x10; ret
    c.put(&[0x83, 0xec, 0x10, 0xc6, 0x44, 0x24, 2, 7, 0xc7, 0x44, 0x24, 3, 1, 0, 0, 0, 0x8d, 0x04, 0x24, 0x8b, 0x11, 0x50, 0xff, 0x52, 8]);
    c.put(&[0x83, 0xc4, 0x10, 0xc3]);
    let s = c.source(f);
    assert!(!s.contains("o1") && s.contains("o0"), "{s}");
}

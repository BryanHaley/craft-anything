//! Small programs as Visual C++ links them, written as machine code by hand: what one function's
//! code says of another only shows with both.

use craft_anything_decompile::image::{Image, Import, Section};
use craft_anything_decompile::program::{ExceptionTable, Program};
use craft_anything_decompile::raise::{ACCESSORS, REPEATED, SAME};
use craft_anything_decompile::reach::{ECX, Export, Module};
use craft_anything_decompile::shape::{Gives, Shapes};
use craft_anything_decompile::{Studied, decompile_as};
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

    fn jump(&mut self, to: u32) -> &mut Self {
        self.bytes.push(0xe9);
        let next = AT + self.bytes.len() as u32 + 4;
        self.bytes.extend_from_slice(&to.wrapping_sub(next).to_le_bytes());
        self
    }

    /// Code that's no function by itself, as what cleans up is.
    fn apart(&mut self, bytes: &[u8]) -> u32 {
        let at = self.function();
        self.starts.remove(&at);
        self.put(bytes);
        at
    }

    /// A function with a frame for exceptions, twelve bytes of the stack, and what cleans up.
    fn framed(&mut self, unwind: Vec<(i32, u32)>) -> u32 {
        let f = self.function();
        self.guards.insert(f, ExceptionTable { unwind, ..ExceptionTable::default() });
        // push -1; push f; mov eax, fs:[0]; push eax; mov fs:[0], esp
        self.put(&[0x6a, 0xff, 0x68]).put(&f.to_le_bytes()).put(&[0x64, 0xa1, 0, 0, 0, 0, 0x50, 0x64, 0x89, 0x25, 0, 0, 0, 0]);
        f
    }

    /// `name` from a library file, at the start of the data.
    fn import(&mut self, name: &str) {
        self.imports.insert(DATA, Import { library: "Engine.dll".into(), name: name.into() });
    }

    /// The source of one of the functions.
    fn source(&self, entry: u32) -> String {
        self.source_as(entry, 0)
    }

    /// The same, with some of the forms that only fit some functions.
    fn source_as(&self, entry: u32, forms: u32) -> String {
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
        decompile_as(&s, &[entry], forms).remove(0).1
    }
}

/// What Visual C++ 7 made of a few lines of our own, functions one after the other.
fn compiled(hex: &str, starts: &[u32]) -> Code {
    let byte = |k: usize| u8::from_str_radix(&hex[k..k + 2], 16).unwrap_or(0x90);
    Code { bytes: (0..hex.len()).step_by(2).map(byte).collect(), starts: starts.iter().copied().collect(), ..Code::default() }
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
/// Whether an object of a class with a destructor is declared, by the start of its name.
fn has(s: &str, name: &str) -> bool {
    let of = |l: &str| l.split_once(' ').is_some_and(|(class, n)| (class.starts_with("Made_") || class == "T0" || class == "T1") && n.starts_with(name));
    s.lines().any(|l| of(l.trim()))
}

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
    assert!(!store.contains("12") && !store.contains("field_c") && s.contains("field_c;"), "{s}");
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
    assert!(!s.contains("*(S12 *)") && s.contains("o0 = *a2;") && s.contains("return o0;") && !s.contains("o1"), "{s}");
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
    assert!(s.contains("Made_00401010().sub_00401030(sub_00401000())"), "{s}");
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
    assert!(s.contains("o0.field_20.sub_00401010()") && !s.contains("o1"), "{s}");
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

/// A stub that moves `this` on is for a member, also when that isn't one of the program's own.
#[test]
fn a_stub_moves_this_on_for_a_function_outside() {
    let mut c = Code::default();
    // mov eax, [ecx]; ret
    let outside = c.apart(&[0x8b, 0x01, 0xc3]);
    let f = c.function();
    // add ecx, 0x20; jmp outside
    c.put(&[0x83, 0xc1, 0x20]).jump(outside);
    let s = c.source(f);
    assert!(s.contains("this->field_20.sub_00401000()"), "{s}");
}

/// `or eax, -1` puts a number in the register; it doesn't take what a call gave.
#[test]
fn a_number_made_with_or_is_not_what_a_call_gave() {
    let mut c = Code::default();
    let callee = c.function();
    // mov dword [ecx], 0; ret
    c.put(&[0xc7, 0x01, 0, 0, 0, 0, 0xc3]);
    c.function();
    // call callee; or eax, -1; ret
    c.call(callee).put(&[0x83, 0xc8, 0xff, 0xc3]);
    let s = c.source(callee);
    assert!(head(&s, callee).starts_with("void "), "{s}");
}

/// A number stored by the instruction itself, each time again, is a fraction's when it looks it.
#[test]
fn a_likely_fraction_is_stored_as_one() {
    let mut c = Code::default();
    let f = c.function();
    // mov dword [ecx], -24.0; mov dword [ecx+4], -24.0; mov dword [ecx+8], 7; ret
    c.put(&[0xc7, 0x01]).put(&(-24.0f32).to_le_bytes()).put(&[0xc7, 0x41, 4]).put(&(-24.0f32).to_le_bytes()).put(&[0xc7, 0x41, 8, 7, 0, 0, 0, 0xc3]);
    let s = c.source(f);
    assert_eq!(s.matches("= -24.0f").count(), 2, "{s}");
    assert!(s.contains("= 7;"), "{s}");
}

/// What's stored in a local can't change what's read through a pointer the function was given.
#[test]
fn a_store_to_a_local_leaves_what_this_has() {
    let mut c = Code::default();
    let f = c.function();
    // sub esp, 8; mov eax, [ecx]; mov edx, [ecx+4]; mov [esp], eax; mov [esp+4], edx; lea eax, [esp]; mov edx, [ecx+8]; push eax; call [edx+8];
    c.put(&[0x83, 0xec, 8, 0x8b, 0x01, 0x8b, 0x51, 4, 0x89, 0x04, 0x24, 0x89, 0x54, 0x24, 4, 0x8d, 0x04, 0x24, 0x8b, 0x51, 8, 0x50, 0xff, 0x52, 8]);
    // add esp, 4; add esp, 8; ret
    c.put(&[0x83, 0xc4, 4, 0x83, 0xc4, 8, 0xc3]);
    let s = c.source(f);
    assert!(s.contains("o0.field_4 = ") && !s.contains("i1 = "), "{s}");
}

/// A function with a `try` around a call, and a `catch (...)` that sets a number.
#[test]
fn what_is_done_when_something_is_thrown_is_in_a_catch() {
    let mut c = Code::default();
    let callee = c.function();
    // inc dword [DATA+32]; ret
    c.put(&[0xff, 0x05]).put(&(DATA + 32).to_le_bytes()).put(&[0xc3]);
    let library = c.function();
    c.put(&[0xc3]);
    // mov eax, table; jmp library
    let handler = c.apart(&[0xb8]);
    c.put(&(DATA + 64).to_le_bytes()).jump(library);
    let f = c.function();
    // push ebp; mov ebp, esp; push -1; push handler; mov eax, fs:[0]; push eax; mov fs:[0], esp
    c.put(&[0x55, 0x8b, 0xec, 0x6a, 0xff, 0x68]).put(&handler.to_le_bytes()).put(&[0x64, 0xa1, 0, 0, 0, 0, 0x50, 0x64, 0x89, 0x25, 0, 0, 0, 0]);
    // mov dword [ebp-4], 0; call callee
    c.put(&[0xc7, 0x45, 0xfc, 0, 0, 0, 0]).call(callee);
    let onward = AT + c.bytes.len() as u32;
    // mov dword [ebp-4], -1; mov ecx, [ebp-12]; mov fs:[0], ecx; mov esp, ebp; pop ebp; ret
    c.put(&[0xc7, 0x45, 0xfc, 0xff, 0xff, 0xff, 0xff, 0x8b, 0x4d, 0xf4, 0x64, 0x89, 0x0d, 0, 0, 0, 0, 0x8b, 0xe5, 0x5d, 0xc3]);
    let body = AT + c.bytes.len() as u32;
    // mov dword [DATA+36], 77; mov eax, onward; ret
    c.put(&[0xc7, 0x05]).put(&(DATA + 36).to_le_bytes()).put(&[77, 0, 0, 0, 0xb8]).put(&onward.to_le_bytes()).put(&[0xc3]);
    // The table, two states, the one `try` with states 0 to 0 and 1, and what it catches.
    let mut words = vec![0u32; 16];
    words.extend([0x1993_0520, 2, DATA + 96, 1, DATA + 112, 0, 0, 0]);
    words.extend([u32::MAX, 0, u32::MAX, 0, 0, 0, 1, 1, DATA + 132, 0, 0, 0, body]);
    c.data = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let s = c.source(f);
    let (tried, caught) = s.split_once("} catch (...) {").unwrap_or_default();
    assert!(tried.split_once("try {").is_some_and(|t| t.1.contains(&format!("sub_{callee:08x}("))), "{s}");
    assert!(caught.contains("= 77;"), "{s}");
}

/// A last call that's a jump puts its arguments where the function's own were, also for a function
/// that takes any number.
#[test]
fn a_jump_to_what_takes_any_number_passes_them() {
    let mut c = Code::default();
    let callee = c.function();
    // mov eax, [esp+4]; lea ecx, [esp+8]; mov [eax], ecx; ret
    c.put(&[0x8b, 0x44, 0x24, 4, 0x8d, 0x4c, 0x24, 8, 0x89, 0x08, 0xc3]);
    c.function();
    // push 1; call; add esp, 4; push 2; push 1; call; add esp, 8; push 3; push 2; push 1; call; add esp, 12; ret
    c.put(&[0x6a, 1]).call(callee).put(&[0x83, 0xc4, 4, 0x6a, 2, 0x6a, 1]).call(callee).put(&[0x83, 0xc4, 8]);
    c.put(&[0x6a, 3, 0x6a, 2, 0x6a, 1]).call(callee).put(&[0x83, 0xc4, 12, 0xc3]);
    let f = c.function();
    // mov eax, [esp+4]; add eax, [esp+8]; mov dword [esp+4], 77; mov [esp+8], eax; jmp callee
    c.put(&[0x8b, 0x44, 0x24, 4, 0x03, 0x44, 0x24, 8, 0xc7, 0x44, 0x24, 4, 77, 0, 0, 0, 0x89, 0x44, 0x24, 8]).jump(callee);
    let s = c.source(f);
    assert!(s.contains("...)") && s.contains("(77, a"), "{s}");
}

/// Memory given back with its place as well is of an object made there, when there's anything there.
#[test]
fn an_object_made_in_a_place_is_a_new_with_one() {
    let mut c = Code::default();
    let gone = plain(&mut c);
    let make = c.function();
    // mov eax, [esp+4]; mov [ecx], eax; mov eax, ecx; ret 4
    c.put(&[0x8b, 0x44, 0x24, 4, 0x89, 0x01, 0x8b, 0xc1, 0xc2, 4, 0]);
    // mov eax, [ebp+4]; push eax; mov ecx, [ebp-0x10]; push ecx; call gone; add esp, 8; ret
    let end = c.apart(&[0x8b, 0x45, 4, 0x50, 0x8b, 0x4d, 0xf0, 0x51]);
    c.call(gone).put(&[0x83, 0xc4, 8, 0xc3]);
    let f = c.framed(vec![(-1, end)]);
    // push ecx; mov ecx, [esp+0x14]; mov [esp], ecx; test ecx, ecx; mov dword [esp+0xc], 0; je out; mov eax, [esp+0x18]; push eax; call make;
    c.put(&[0x51, 0x8b, 0x4c, 0x24, 0x14, 0x89, 0x0c, 0x24, 0x85, 0xc9, 0xc7, 0x44, 0x24, 0x0c, 0, 0, 0, 0, 0x74, 10]);
    c.put(&[0x8b, 0x44, 0x24, 0x18, 0x50]).call(make);
    // out: mov ecx, [esp+4]; mov fs:[0], ecx; add esp, 0x10; ret
    c.put(&[0x8b, 0x4c, 0x24, 4, 0x64, 0x89, 0x0d, 0, 0, 0, 0, 0x83, 0xc4, 0x10, 0xc3]);
    let s = c.source(f);
    assert!(s.contains("new ((void *)a1) T0(a2);"), "{s}");
}

/// A frame made ready for what's thrown, though nothing left in the function throws.
#[test]
fn a_frame_nothing_uses_was_for_something_taken_out() {
    let mut c = Code::default();
    let gone = c.function();
    // mov dword [ecx], 0; ret
    c.put(&[0xc7, 0x01, 0, 0, 0, 0, 0xc3]);
    // mov ecx, [ebp-0x10]; jmp gone
    let end = c.apart(&[0x8b, 0x4d, 0xf0]);
    c.jump(gone);
    let f = c.framed(vec![(-1, end)]);
    // mov dword [ecx+4], 1; mov eax, ecx; mov ecx, [esp]; mov fs:[0], ecx; add esp, 12; ret
    c.put(&[0xc7, 0x41, 4, 1, 0, 0, 0, 0x8b, 0xc1, 0x8b, 0x0c, 0x24, 0x64, 0x89, 0x0d, 0, 0, 0, 0, 0x83, 0xc4, 12, 0xc3]);
    let s = c.source(f);
    assert!(s.contains("throw") && has(&s, "m0"), "{s}");
}

/// The state is stored from a register that's cleared on each of the ways that meet before it.
#[test]
fn a_state_stored_from_a_register_is_known_where_ways_meet() {
    let mut c = Code::default();
    let gone = c.function();
    // mov dword [ecx], 0; ret
    c.put(&[0xc7, 0x01, 0, 0, 0, 0, 0xc3]);
    let work = c.function();
    // mov dword [ecx+4], 2; ret
    c.put(&[0xc7, 0x41, 4, 2, 0, 0, 0, 0xc3]);
    // mov ecx, [ebp-0x10]; jmp gone
    let end = c.apart(&[0x8b, 0x4d, 0xf0]);
    c.jump(gone);
    let f = c.framed(vec![(-1, end)]);
    // push ecx; push esi; mov esi, ecx; xor eax, eax; cmp [DATA], eax; mov [esp+4], esi; jne on; mov dword [DATA], 1;
    c.put(&[0x51, 0x56, 0x8b, 0xf1, 0x33, 0xc0, 0x39, 0x05])
        .put(&DATA.to_le_bytes())
        .put(&[0x89, 0x74, 0x24, 4, 0x75, 10, 0xc7, 0x05])
        .put(&DATA.to_le_bytes());
    // on: mov dword [esi], DATA; mov ecx, esi; mov [esp+0x10], eax; call work;
    c.put(&[1, 0, 0, 0, 0xc7, 0x06]).put(&DATA.to_le_bytes()).put(&[0x8b, 0xce, 0x89, 0x44, 0x24, 0x10]).call(work);
    // mov ecx, [esp+8]; mov eax, esi; pop esi; mov fs:[0], ecx; add esp, 0x10; ret
    c.put(&[0x8b, 0x4c, 0x24, 8, 0x8b, 0xc6, 0x5e, 0x64, 0x89, 0x0d, 0, 0, 0, 0, 0x83, 0xc4, 0x10, 0xc3]);
    let s = c.source(f);
    assert!(has(&s, "m0"), "{s}");
}

/// The place of an object that's ended is the same one, though it was worked out on two ways.
#[test]
fn an_object_ended_where_ways_meet_is_one() {
    let mut c = Code::default();
    let gone = c.function();
    // mov dword [ecx], 0; ret
    c.put(&[0xc7, 0x01, 0, 0, 0, 0, 0xc3]);
    let work = c.function();
    // mov dword [ecx], 3; mov eax, [DATA]; ret
    c.put(&[0xc7, 0x01, 3, 0, 0, 0, 0xa1]).put(&DATA.to_le_bytes()).put(&[0xc3]);
    // lea ecx, [ebp-0x10]; jmp gone
    let end = c.apart(&[0x8d, 0x4d, 0xf0]);
    c.jump(gone);
    let f = c.framed(vec![(-1, end)]);
    // push ecx; lea ecx, [esp]; call work; lea ecx, [esp]; mov dword [esp+0xc], 0; call work; test eax, eax; lea ecx, [esp]; je on;
    c.put(&[0x51, 0x8d, 0x0c, 0x24]).call(work).put(&[0x8d, 0x0c, 0x24, 0xc7, 0x44, 0x24, 0x0c, 0, 0, 0, 0]).call(work);
    c.put(&[0x85, 0xc0, 0x8d, 0x0c, 0x24, 0x74, 8]).call(work).put(&[0x8d, 0x0c, 0x24]);
    // on: mov dword [esp+0xc], -1; call gone; mov ecx, [esp+4]; mov fs:[0], ecx; add esp, 0x10; ret
    c.put(&[0xc7, 0x44, 0x24, 0x0c, 0xff, 0xff, 0xff, 0xff]).call(gone);
    c.put(&[0x8b, 0x4c, 0x24, 4, 0x64, 0x89, 0x0d, 0, 0, 0, 0, 0x83, 0xc4, 0x10, 0xc3]);
    let s = c.source(f);
    assert!(has(&s, "o0") && s.matches(&format!("sub_{gone:08x}();")).count() == 2, "{s}");
}

/// The last part's destructor, put where it ends, leaves the function on each of its ways.
#[test]
fn a_last_part_ends_on_every_way_out() {
    let mut c = Code::default();
    let free = c.function();
    // mov dword [ecx], 0; ret
    c.put(&[0xc7, 0x01, 0, 0, 0, 0, 0xc3]);
    let gone = c.function();
    // mov eax, [ecx]; dec dword [eax]; cmp dword [eax], 0; jle l; mov dword [ecx], DATA; ret; l: jmp free
    c.put(&[0x8b, 0x01, 0xff, 0x08, 0x83, 0x38, 0, 0x7e, 7, 0xc7, 0x01]).put(&DATA.to_le_bytes()).put(&[0xc3]).jump(free);
    let work = c.function();
    // mov dword [ecx+4], 2; ret
    c.put(&[0xc7, 0x41, 4, 2, 0, 0, 0, 0xc3]);
    // mov ecx, [ebp-0x10]; jmp gone
    let end = c.apart(&[0x8b, 0x4d, 0xf0]);
    c.jump(gone);
    let f = c.framed(vec![(-1, end)]);
    // push ecx; push esi; mov esi, ecx; mov [esp+4], esi; mov dword [esp+0x10], 0; call work;
    c.put(&[0x51, 0x56, 0x8b, 0xf1, 0x89, 0x74, 0x24, 4, 0xc7, 0x44, 0x24, 0x10, 0, 0, 0, 0]).call(work);
    // mov eax, [esi]; mov dword [esp+0x10], -1; dec dword [eax]; cmp dword [eax], 0; jle l; mov dword [esi], DATA;
    c.put(&[0x8b, 0x06, 0xc7, 0x44, 0x24, 0x10, 0xff, 0xff, 0xff, 0xff, 0xff, 0x08, 0x83, 0x38, 0, 0x7e, 22, 0xc7, 0x06]).put(&DATA.to_le_bytes());
    // pop esi; mov ecx, [esp+4]; mov fs:[0], ecx; add esp, 0x10; ret
    c.put(&[0x5e, 0x8b, 0x4c, 0x24, 4, 0x64, 0x89, 0x0d, 0, 0, 0, 0, 0x83, 0xc4, 0x10, 0xc3]);
    // l: mov ecx, esi; call free; mov ecx, [esp+8]; pop esi; mov fs:[0], ecx; add esp, 0x10; ret
    c.put(&[0x8b, 0xce]).call(free).put(&[0x8b, 0x4c, 0x24, 8, 0x5e, 0x64, 0x89, 0x0d, 0, 0, 0, 0, 0x83, 0xc4, 0x10, 0xc3]);
    let s = c.source(f);
    assert!(has(&s, "m0") && s.contains(&format!("C_{f:08x}::~C_{f:08x}()")), "{s}");
}

/// A class with a table built on one with a destructor and a table of its own.
#[test]
fn a_class_with_a_table_is_built_on_its_first_part() {
    let mut c = Code::default();
    let gone = c.function();
    // mov dword [ecx+4], 0; ret
    c.put(&[0xc7, 0x41, 4, 0, 0, 0, 0, 0xc3]);
    let work = c.function();
    // mov dword [ecx+8], 2; ret
    c.put(&[0xc7, 0x41, 8, 2, 0, 0, 0, 0xc3]);
    c.data = work.to_le_bytes().to_vec();
    // mov ecx, [ebp-0x10]; jmp gone
    let end = c.apart(&[0x8b, 0x4d, 0xf0]);
    c.jump(gone);
    let f = c.framed(vec![(-1, end)]);
    // push ecx; push esi; mov esi, ecx; mov [esp+4], esi; mov dword [esi], DATA; mov dword [esp+0x10], 0; call work;
    c.put(&[0x51, 0x56, 0x8b, 0xf1, 0x89, 0x74, 0x24, 4, 0xc7, 0x06]).put(&DATA.to_le_bytes()).put(&[0xc7, 0x44, 0x24, 0x10, 0, 0, 0, 0]).call(work);
    // mov ecx, esi; mov dword [esp+0x10], -1; call gone; mov ecx, [esp+8]; pop esi; mov fs:[0], ecx; add esp, 0x10; ret
    c.put(&[0x8b, 0xce, 0xc7, 0x44, 0x24, 0x10, 0xff, 0xff, 0xff, 0xff]).call(gone);
    c.put(&[0x8b, 0x4c, 0x24, 8, 0x5e, 0x64, 0x89, 0x0d, 0, 0, 0, 0, 0x83, 0xc4, 0x10, 0xc3]);
    let s = c.source(f);
    assert!(s.contains("__declspec(novtable) T0") && s.contains(&format!("struct C_{f:08x} : T0")), "{s}");
}

/// Undoes a frame with one register pushed on top of a local's four bytes: `mov ecx, [esp+8]; pop esi;
/// mov fs:[0], ecx; add esp, 0x10; ret`
const LEAVE: [u8; 16] = [0x8b, 0x4c, 0x24, 8, 0x5e, 0x64, 0x89, 0x0d, 0, 0, 0, 0, 0x83, 0xc4, 0x10, 0xc3];

/// What the next round reads is set after what reads it.
#[test]
fn a_loops_variables_move_on_in_the_order_they_are_read() {
    let mut c = Code::default();
    let f = c.function();
    // mov eax, [esp+4]; mov ecx, [eax+8]; mov dl, [ecx+0x15]; test dl, dl; jne out;
    c.put(&[0x8b, 0x44, 0x24, 4, 0x8b, 0x48, 8, 0x8a, 0x51, 0x15, 0x84, 0xd2, 0x75, 12]);
    // l: mov eax, ecx; mov ecx, [eax+8]; mov dl, [ecx+0x15]; test dl, dl; je l; out: ret
    c.put(&[0x8b, 0xc1, 0x8b, 0x48, 8, 0x8a, 0x51, 0x15, 0x84, 0xd2, 0x74, 0xf4, 0xc3]);
    let s = c.source(f);
    // Going round, the argument gets the variable as it still is from the round before.
    let round = s.split_once("do {").or(s.split_once(") {")).map_or("", |x| x.1);
    let sets: Vec<(&str, &str)> = round.lines().filter_map(|l| l.trim().strip_suffix(';')?.split_once(" = ")).collect();
    let copy = sets.iter().position(|x| x.0 == "a1");
    assert!(copy.is_some_and(|k| sets[..k].iter().all(|x| x.0 != sets[k].1)), "{s}");
}

/// The compiler doesn't note the end of a last part whose destructor can't throw.
#[test]
fn a_function_that_ends_one_part_ends_them_all() {
    let mut c = Code::default();
    let base = c.function();
    // mov dword [ecx], DATA; ret
    c.put(&[0xc7, 0x01]).put(&DATA.to_le_bytes()).put(&[0xc3]);
    let gone = c.function();
    // mov dword [ecx], 0; ret
    c.put(&[0xc7, 0x01, 0, 0, 0, 0, 0xc3]);
    let work = c.function();
    // mov dword [ecx+4], 2; ret
    c.put(&[0xc7, 0x41, 4, 2, 0, 0, 0, 0xc3]);
    // mov ecx, [ebp-0x10]; jmp base
    let first = c.apart(&[0x8b, 0x4d, 0xf0]);
    c.jump(base);
    // mov ecx, [ebp-0x10]; add ecx, 8; jmp gone
    let second = c.apart(&[0x8b, 0x4d, 0xf0, 0x83, 0xc1, 8]);
    c.jump(gone);
    let f = c.framed(vec![(-1, first), (0, second)]);
    // push ecx; push esi; mov esi, ecx; mov [esp+4], esi; mov dword [esp+0x10], 1; call work;
    c.put(&[0x51, 0x56, 0x8b, 0xf1, 0x89, 0x74, 0x24, 4, 0xc7, 0x44, 0x24, 0x10, 1, 0, 0, 0]).call(work);
    // lea ecx, [esi+8]; mov byte [esp+0x10], 0; call gone; mov dword [esi], DATA;
    c.put(&[0x8d, 0x4e, 8, 0xc6, 0x44, 0x24, 0x10, 0]).call(gone).put(&[0xc7, 0x06]).put(&DATA.to_le_bytes()).put(&LEAVE);
    let s = c.source(f);
    assert!(has(&s, "m0") && has(&s, "m1") && s.contains(&format!("::~C_{f:08x}()")), "{s}");
}

/// Two texts compared, with what follows written after each way it ends.
#[test]
fn a_comparison_of_strings_with_two_ends_is_one_call() {
    let mut c = Code::default();
    let f = c.function();
    // mov eax, [esp+4]; mov ecx, [esp+8]; push ebx; l: mov dl, [eax]; mov bl, [ecx]; cmp dl, bl; jne d;
    c.put(&[0x8b, 0x44, 0x24, 4, 0x8b, 0x4c, 0x24, 8, 0x53, 0x8a, 0x10, 0x8a, 0x19, 0x3a, 0xd3, 0x75, 33]);
    // test dl, dl; je z; mov dl, [eax+1]; mov bl, [ecx+1]; cmp dl, bl; jne d;
    c.put(&[0x84, 0xd2, 0x74, 20, 0x8a, 0x50, 1, 0x8a, 0x59, 1, 0x3a, 0xd3, 0x75, 19]);
    // add eax, 2; add ecx, 2; test dl, dl; jne l;
    c.put(&[0x83, 0xc0, 2, 0x83, 0xc1, 2, 0x84, 0xd2, 0x75, 0xe0]);
    // z: xor eax, eax; mov [DATA], eax; pop ebx; ret
    c.put(&[0x33, 0xc0, 0xa3]).put(&DATA.to_le_bytes()).put(&[0x5b, 0xc3]);
    // d: sbb eax, eax; sbb eax, -1; mov [DATA], eax; pop ebx; ret
    c.put(&[0x1b, 0xc0, 0x83, 0xd8, 0xff, 0xa3]).put(&DATA.to_le_bytes()).put(&[0x5b, 0xc3]);
    let s = c.source(f);
    assert!(s.matches("strcmp(").count() == 2 && !s.contains("while") && !s.contains("for ("), "{s}");
}

/// A call gives back the object it makes: the function goes on with that, or with what it read
/// from it before it noted that the object is there.
#[test]
fn an_object_is_there_from_the_call_that_makes_it() {
    let mut c = Code::default();
    let gone = c.function();
    // mov dword [ecx], 0; ret
    c.put(&[0xc7, 0x01, 0, 0, 0, 0, 0xc3]);
    let make = c.function();
    // mov dword [ecx], 5; mov eax, [DATA+44]; ret
    c.put(&[0xc7, 0x01, 5, 0, 0, 0, 0xa1]).put(&(DATA + 44).to_le_bytes()).put(&[0xc3]);
    let work = c.function();
    // mov eax, [DATA]; mov [ecx], eax; ret
    c.put(&[0xa1]).put(&DATA.to_le_bytes()).put(&[0x89, 0x01, 0xc3]);
    // lea ecx, [ebp-0x10]; jmp gone
    let end = c.apart(&[0x8d, 0x4d, 0xf0]);
    c.jump(gone);
    // mov esi, eax; mov dword [esp+0x10], 0; mov ecx, esi; or with what it holds, which goes to two places:
    // mov esi, [esp+4]; mov dword [esp+0x10], 0; mov [DATA+32], esi; mov [DATA+36], esi; lea ecx, [esp+4]
    let stored = [0x89, 0x35, 0x20, 0x90, 0x40, 0, 0x89, 0x35, 0x24, 0x90, 0x40, 0, 0x8d, 0x4c, 0x24, 4];
    let place = [0x8d, 0x4c, 0x24, 4];
    for (before, after, again) in [(&[0x8b, 0xf0][..], &[0x8b, 0xce][..], &[0x8b, 0xce][..]), (&[0x8b, 0x74, 0x24, 4], &stored, &place)] {
        let f = c.framed(vec![(-1, end)]);
        // push ecx; push esi; lea ecx, [esp+4]; call make;
        c.put(&[0x51, 0x56, 0x8d, 0x4c, 0x24, 4]).call(make).put(before).put(&[0xc7, 0x44, 0x24, 0x10, 0, 0, 0, 0]).put(after).call(work);
        // It's worked on twice, so that it isn't all one expression.
        c.put(again).call(work);
        // lea ecx, [esp+4]; mov dword [esp+0x10], -1; call gone;
        c.put(&[0x8d, 0x4c, 0x24, 4, 0xc7, 0x44, 0x24, 0x10, 0xff, 0xff, 0xff, 0xff]).call(gone).put(&LEAVE);
        let s = c.source(f);
        // Through what the call gave back it's a temporary, which works on itself.
        let object = before.len() == 2 && s.contains("&C_00401010())->then_1()");
        assert!((object || before.len() != 2 && has(&s, "o")) && !s.contains("// State"), "{s}");
    }
}

/// A destructor's code is found where one way through it goes on to the other, and where the
/// function has the part's address in a register that it moves on.
#[test]
fn a_destructor_in_the_functions_own_code_is_found() {
    let mut c = Code::default();
    let tick = c.function();
    // inc dword [DATA+32]; ret
    c.put(&[0xff, 0x05]).put(&(DATA + 32).to_le_bytes()).put(&[0xc3]);
    let work = c.function();
    // mov dword [ecx+4], 2; ret
    c.put(&[0xc7, 0x41, 4, 2, 0, 0, 0, 0xc3]);
    // test eax, eax; je x; cmp dword [eax+4], 0; je y; call tick; y: mov dword [DATA+36], 1; x:
    let rest = |c: &mut Code| {
        c.put(&[0x85, 0xc0, 0x74, 21, 0x83, 0x78, 4, 0, 0x74, 5]).call(tick).put(&[0xc7, 0x05]).put(&(DATA + 36).to_le_bytes()).put(&[1, 0, 0, 0]);
    };
    let gone = c.function();
    // mov eax, [ecx]; ...; ret
    c.put(&[0x8b, 0x01]);
    rest(&mut c);
    c.put(&[0xc3]);
    // mov ecx, [ebp-0x10]; add ecx, 8; jmp gone
    let end = c.apart(&[0x8b, 0x4d, 0xf0, 0x83, 0xc1, 8]);
    c.jump(gone);
    let f = c.framed(vec![(-1, end)]);
    // push ecx; push esi; mov esi, ecx; mov [esp+4], esi; mov dword [esp+0x10], 0; call work;
    c.put(&[0x51, 0x56, 0x8b, 0xf1, 0x89, 0x74, 0x24, 4, 0xc7, 0x44, 0x24, 0x10, 0, 0, 0, 0]).call(work);
    // mov eax, [esi+8]; mov dword [esp+0x10], -1; ...
    c.put(&[0x8b, 0x46, 8, 0xc7, 0x44, 0x24, 0x10, 0xff, 0xff, 0xff, 0xff]);
    rest(&mut c);
    c.put(&LEAVE);
    let s = c.source(f);
    assert!(has(&s, "m0") && s.contains(&format!("::~C_{f:08x}()")), "{s}");

    // add ecx, 4; jmp work
    let gone = c.function();
    c.put(&[0x83, 0xc1, 4]).jump(work);
    let end = c.apart(&[0x8b, 0x4d, 0xf0, 0x83, 0xc1, 8]);
    c.jump(gone);
    let f = c.framed(vec![(-1, end)]);
    // push ecx; push esi; mov [esp+4], ecx; lea esi, [ecx+8]; mov dword [esp+0x10], 0; mov ecx, esi; call work;
    c.put(&[0x51, 0x56, 0x89, 0x4c, 0x24, 4, 0x8d, 0x71, 8, 0xc7, 0x44, 0x24, 0x10, 0, 0, 0, 0, 0x8b, 0xce]).call(work);
    // add esi, 4; mov ecx, esi; mov dword [esp+0x10], -1; call work;
    c.put(&[0x83, 0xc6, 4, 0x8b, 0xce, 0xc7, 0x44, 0x24, 0x10, 0xff, 0xff, 0xff, 0xff]).call(work).put(&LEAVE);
    let s = c.source(f);
    assert!(has(&s, "m0") && s.contains(&format!("::~C_{f:08x}()")), "{s}");
}

/// An object's end noted once before a test is on both ways from there, and an end that shares
/// its last call with other code is still one.
#[test]
fn an_end_the_compiler_moved_or_shared_is_found() {
    let mut c = Code::default();
    let free = c.function();
    // mov dword [ecx], 0; ret
    c.put(&[0xc7, 0x01, 0, 0, 0, 0, 0xc3]);
    let make = c.function();
    // mov dword [ecx], DATA; ret
    c.put(&[0xc7, 0x01]).put(&DATA.to_le_bytes()).put(&[0xc3]);
    let ask = c.function();
    // mov eax, [ecx]; mov eax, [eax]; mov [DATA+40], eax; ret
    c.put(&[0x8b, 0x01, 0x8b, 0x00, 0xa3]).put(&(DATA + 40).to_le_bytes()).put(&[0xc3]);
    // mov eax, [ecx]; cmp dword [eax], 0; jne x; jmp free; x: ret
    let gone = c.function();
    c.put(&[0x8b, 0x01, 0x83, 0x38, 0, 0x75, 5]).jump(free).put(&[0xc3]);
    // lea ecx, [ebp-0x10]; jmp gone
    let end = c.apart(&[0x8d, 0x4d, 0xf0]);
    c.jump(gone);
    // mov eax, [esp+4]; cmp dword [eax], 0; jne x; lea ecx, [esp+4]; call free; x:
    let inside = |c: &mut Code| {
        c.put(&[0x8b, 0x44, 0x24, 4, 0x83, 0x38, 0, 0x75, 9, 0x8d, 0x4c, 0x24, 4]).call(free);
    };
    let f = c.framed(vec![(-1, end)]);
    // push ecx; push esi; lea ecx, [esp+4]; call make; lea ecx, [esp+4]; mov dword [esp+0x10], 0; call ask;
    let start = [0x8d, 0x4c, 0x24, 4, 0xc7, 0x44, 0x24, 0x10, 0, 0, 0, 0];
    c.put(&[0x51, 0x56, 0x8d, 0x4c, 0x24, 4]).call(make).put(&start).call(ask);
    // test eax, eax; mov dword [esp+0x10], -1; je l;
    c.put(&[0x85, 0xc0, 0xc7, 0x44, 0x24, 0x10, 0xff, 0xff, 0xff, 0xff, 0x74, 39]);
    inside(&mut c);
    // mov eax, 1
    c.put(&[0xb8, 1, 0, 0, 0]).put(&LEAVE);
    inside(&mut c);
    // xor eax, eax
    c.put(&[0x33, 0xc0]).put(&LEAVE);
    let s = c.source(f);
    assert!(has(&s, "o") && !s.contains("// State"), "{s}");

    let f = c.framed(vec![(-1, end)]);
    // push ecx; push esi; mov esi, ecx; cmp dword [DATA], 0; je on; mov ecx, esi; jmp last;
    c.put(&[0x51, 0x56, 0x8b, 0xf1, 0x83, 0x3d]).put(&DATA.to_le_bytes()).put(&[0, 0x74, 4, 0x8b, 0xce, 0xeb, 47]);
    // on: as before
    c.put(&[0x8d, 0x4c, 0x24, 4]).call(make).put(&start).call(ask).put(&[0xc7, 0x44, 0x24, 0x10, 0xff, 0xff, 0xff, 0xff]);
    // ...; last: call free
    inside(&mut c);
    c.put(&LEAVE);
    let s = c.source(f);
    assert!(has(&s, "o") && !s.contains("// State"), "{s}");
}

/// What's passed on was moved on in the register it was loaded over itself in: a variable was.
#[test]
fn a_pointer_moved_on_before_it_is_passed_is_a_variable() {
    let mut c = Code::default();
    let g = c.function();
    // mov eax, [esp+4]; mov eax, [eax]; ret
    c.put(&[0x8b, 0x44, 0x24, 4, 0x8b, 0, 0xc3]);
    let passes = |c: &mut Code, add: &[u8]| {
        let f = c.function();
        // mov eax, [esp+4]; mov eax, [eax]; ...; push eax; call g; add esp, 4; ret
        c.put(&[0x8b, 0x44, 0x24, 4, 0x8b, 0]).put(add).call(g).put(&[0x83, 0xc4, 4, 0xc3]);
        f
    };
    // add eax, 12; push eax
    let moved = passes(&mut c, &[0x83, 0xc0, 12, 0x50]);
    // lea ecx, [eax+12]; push ecx
    let summed = passes(&mut c, &[0x8d, 0x48, 12, 0x51]);
    let call = |f: u32| c.source(f).lines().rfind(|l| l.contains(&format!("sub_{g:08x}("))).unwrap_or_default().to_string();
    assert!(!call(moved).contains("field_c") && c.source(moved).contains("field_c;"), "{}", c.source(moved));
    assert!(call(summed).contains("field_c)"), "{}", c.source(summed));
}

/// Tests that take a little more off each time, from nothing on, are a `switch`.
#[test]
fn a_number_taken_down_step_by_step_is_a_switch() {
    let mut c = Code::default();
    let f = c.function();
    // mov edx, [esp+4]; sub edx, 0; je a; dec edx; je b; dec edx; je d;
    c.put(&[0x8b, 0x54, 0x24, 4, 0x83, 0xea, 0, 0x74, 12, 0x4a, 0x74, 15, 0x4a, 0x74, 18]);
    // mov eax, 9; ret; a: mov eax, 5; ret; b: mov eax, 6; ret; d: mov eax, 7; ret
    for n in [9, 5, 6, 7] {
        c.put(&[0xb8, n, 0, 0, 0, 0xc3]);
    }
    let s = c.source(f);
    assert!(s.contains("switch (") && ["case 0:", "case 1:", "case 2:"].iter().all(|k| s.contains(k)), "{s}");
}

/// A part that's an array of objects is made by a call that has their constructor and destructor.
#[test]
fn an_array_that_is_a_part_is_declared_as_one() {
    let mut c = Code::default();
    let (make, end, work) = (plain(&mut c), plain(&mut c), c.function());
    // mov dword [ecx+0x40], 2; ret
    c.put(&[0xc7, 0x41, 0x40, 2, 0, 0, 0, 0xc3]);
    let makes = c.function();
    // mov eax, [esp+4]; mov dword [eax], 0; ret 20
    c.put(&[0x8b, 0x44, 0x24, 4, 0xc7, 0, 0, 0, 0, 0, 0xc2, 20, 0]);
    let unmakes = c.function();
    // mov eax, [esp+4]; mov dword [eax], 0; ret 16
    c.put(&[0x8b, 0x44, 0x24, 4, 0xc7, 0, 0, 0, 0, 0, 0xc2, 16, 0]);
    let given = |more: &[u32]| more.iter().flat_map(|a| [&[0x68][..], &a.to_le_bytes()].concat()).collect::<Vec<u8>>();
    // push end; push 4; push 12; mov eax, [ebp-0x10]; add eax, 8; push eax; call unmakes; ret
    let clean = c.apart(&given(&[end]));
    c.put(&[0x6a, 4, 0x6a, 12, 0x8b, 0x45, 0xf0, 0x83, 0xc0, 8, 0x50]).call(unmakes).put(&[0xc3]);
    let f = c.framed(vec![(-1, clean)]);
    // push ecx; push esi; mov esi, ecx; mov [esp+4], esi; push end; push make; push 4; push 12; lea eax, [esi+8]; push eax;
    c.put(&[0x51, 0x56, 0x8b, 0xf1, 0x89, 0x74, 0x24, 4]).put(&given(&[end, make])).put(&[0x6a, 4, 0x6a, 12, 0x8d, 0x46, 8, 0x50]);
    // call makes; mov ecx, esi; mov dword [esp+0x10], 0; call work; mov eax, esi
    c.call(makes).put(&[0x8b, 0xce, 0xc7, 0x44, 0x24, 0x10, 0, 0, 0, 0]).call(work).put(&[0x8b, 0xc6]).put(&LEAVE);
    let s = c.source(f);
    let class = format!("A_{make:08x}_{end:08x}");
    let calls = |l: &&str| l.starts_with(' ') && l.contains(&format!("sub_{makes:08x}("));
    assert!(s.contains(&format!("{class} m0[4];")) && s.lines().filter(calls).count() == 0, "{s}");
    // Its functions are the program's.
    let named = |n: &str| craft_anything_decompile::score::address_in(&format!("??{n}{class}@@QAE@XZ"));
    assert_eq!((named("0"), named("1")), (Some(make), Some(end)));
}

/// Tests that all go to one `return 0`, which stands right after the first, were an `if` each.
#[test]
fn a_return_after_the_first_test_was_an_early_one() {
    let c = compiled(
        "568b7424088b0650e83300000083c40484c0750432c05ec38b4c240c8b1152e81c00000083c40484c074e98b460450e80c00000083c40484c00f95c0\
         5ec39090b801000000c3",
        &[0x401000, 0x401040],
    );
    let s = c.source(0x401000);
    // bool early(int *a, int *b) { if (!part(*a)) return 0; if (!part(*b)) return 0; if (!part(a[1])) return 0; return 1; }
    assert!(!s.contains("&&") && s.matches("return 0;").count() == 3 && s.contains("return 1;"), "{s}");
}

/// What was added to a number that went down first is in the same variable.
#[test]
fn a_number_changed_in_steps_is_one_variable() {
    let c = compiled("8b4c240883f901568b742408740a4e8bc699f7f92bca03f156e81200000083c4045ec390909090909090909090909090b801000000c3", &[0x401000, 0x401030]);
    let s = c.source(0x401000);
    // int round_up(int a, int n) { if (n != 1) { a = a - 1; a = a + (n - a % n); } return part(a); }
    assert!(s.contains("a1 = a1 - 1;") && s.contains("% "), "{s}");
    let sums = s.lines().filter(|l| l.trim().starts_with("a1 = a1 + ")).count();
    assert_eq!(sums, 1, "{s}");
}

/// A part's address that's made ready before the test of what's in it is what the test works on too.
#[test]
fn a_part_is_asked_through_its_own_address() {
    let c = compiled(
        "8b410485c074076a00e822000000c390568bf18b461485c08d4e1074076a00e80c000000c706010000005ec3909090908b4424048901c20400",
        &[0x401000, 0x401010, 0x401030],
    );
    let s = c.source(0x401010);
    // struct Arr { int *d; int n; void clear() { if (n != 0) size(0); } }; void Sum::g() { a.clear(); x[0] = 1; }
    let test = s.lines().find(|l| l.trim().starts_with("if (")).unwrap_or_default();
    assert!(!test.contains("field_14") && !test.contains("field_10") && s.contains("= &this->field_10;"), "{s}");
}

/// One that leads to the next by how far away it is, or by nothing, is found by one expression each time.
#[test]
fn the_next_one_by_distance_is_nothing_or_a_sum() {
    let c = compiled(
        "8b54240485d274088b410403c2c2040033c0c2040090909090909090909090905356578bf98b0785c074368b770403f085f6742d8b5c24108b46083b\
         c3742a5053e83a00000083c40885c074048b06eb038b460485c074098b770403f085f675d75f5e33c05bc204005f8bc65e5bc2040090909090909090\
         90909090909090908b4424042b442408c3",
        &[0x401000, 0x401020, 0x401080],
    );
    let s = c.source(0x401020);
    // Node *at(int d) { return d ? (Node *)(base + d) : 0; } ... n = key < n->key ? at(n->left) : at(n->right);
    assert!(s.matches(" != 0 ? ").count() == 3 && !s.contains("break;"), "{s}");
}

/// A check of an index and the read after it are one function put in place, which reads the size again.
#[test]
fn a_checked_read_is_a_function_of_its_own() {
    let c = compiled(
        "83ec0c56578b7c241885ff8bf17c053b7e047c258d44240850c744240c01000000c744241000000000c744241409000000e87a00000083c4048b0e8d\
         04b95f5e83c40cc204009090909090909090909083ec0c56578bf98b470833f685c07e4085f67c053b77087c258d44240850c744240c01000000c744\
         241000000000c744241409000000e82500000083c4048b4f04c704b1000000008b4708463bf07cc05f5e83c40cc390909090909090909090b8010000\
         00c3",
        &[0x401000, 0x401050, 0x4010b0],
    );
    let s = c.source(0x401050);
    // int &at(int i) { if (i < 0 || i >= n) { Err e; ... complain(&e); } return d[i]; } ... for (...) a.at(i) = 0;
    let (inside, rest) = s.rsplit_once("::sub_").unwrap_or_default();
    assert!(inside.contains("< 0 ||") && inside.contains("sub_004010b0(") && !rest.contains("< 0 ||") && rest.contains("->then("), "{s}");
}

/// A byte that's kept over other calls is in a variable of a byte.
#[test]
fn a_byte_a_call_gives_is_kept_as_one() {
    let c = compiled(
        "53568b74240c56e824000000568ad8e82c00000083c4085e8ac3c70550104000030000005bc390909090909090909090b801000000c3909090909090\
         90909090b801000000c390909090909090909090b801000000c3",
        &[0x401000, 0x401030, 0x401040, 0x401050],
    );
    let s = c.source(0x401000);
    // char both(int a) { char r = asks(a); adds(a); kept = 3; return r; }
    assert!(s.lines().any(|l| l.starts_with("    char ")) && !s.contains("(char)"), "{s}");
}

/// A byte given back where something ends first is a byte still.
#[test]
fn a_byte_given_back_past_a_destructor_is_one() {
    let mut c = compiled(
        "6aff68b810400064a100000000506489250000000083ec14a10090400033442420568b74242857568d4c24308944241ce89b00000033ff3bf7897c24\
         247e21908d4424085056e89500000083c40884c0753e56e89800000083c404473bfe7ce08d4c242cc7442424ffffffffe88f000000b0018b4c241c64\
         890d000000008b4c2418334c24285f5e83c420e9800000008d4c242cc7442424ffffffffe85f00000032c0ebce90909090909090909090908d4d04e9\
         48000000b808904000e95e00000090909090909090909090909090908b4424048901c2040090909090909090b801000000c390909090909090909090\
         b801000000c390909090909090909090c70100000000c39090909090909090903b0d009040007501c3e9f2ffffff9090b801000000c3",
        &[0x401000, 0x4010d0, 0x4010e0, 0x4010f0, 0x401100, 0x401110, 0x401120],
    );
    c.guards.insert(0x4010b8, ExceptionTable { unwind: vec![(-1, 0x4010b0)], ..ExceptionTable::default() });
    let s = c.source(0x401000);
    // bool guarded(int a) { Str s(a); char b[16]; for (...) { if (asks(a, b)) return false; adds(a); } return true; }
    assert!(s.contains("char sub_00401000("), "{s}");
}

/// The compiler notes where an object it passes by value is, which is nothing the source does.
#[test]
fn the_compilers_note_of_an_argument_is_left_out() {
    let mut c = compiled(
        "8bc18b4c2404c700000000008b1185d274048910ff02c20400909090909090908b0185c0740eff088b018338007f05e9ec000000c390909090909090\
         909090908b4424048b10035424088911ff088b4424048338007f098d4c2404e8c0000000c20800909090909090909090909090906aff680811400064\
         a100000000506489250000000083ec08566a018d442408508bf1e8990000006a03518bc4c700000000008b4c240c85c9c744241c0000000089642410\
         740889088b44240cff008bcee87bffffff8b44240485c0c70602000000c7442414ffffffff7414ff088b4c24048339007f098d4c2404e8310000008b\
         4c240c64890d000000005e83c414c3908d4dece918ffffffb808904000e92e0000009090909090909090909090909090c70100000000c39090909090\
         909090908b4424048b5424088910c20800909090b801000000c3",
        &[0x401000, 0x401020, 0x401040, 0x401070, 0x401120, 0x401130, 0x401140],
    );
    c.guards.insert(0x401108, ExceptionTable { unwind: vec![(-1, 0x401100)], ..ExceptionTable::default() });
    let s = c.source(0x401070);
    // void Hand::hands() { Str q = made(1); takes(Str(q), 3); n = 2; } ... Str(const Str &o) { p = 0; if (o.p != 0) { p = o.p; ++*p; } }
    assert!(s.contains("P1((P1_0 *)0") && !s.contains(" = (int)this;"), "{s}");
}

/// What a loop goes to when it's done is no early return.
#[test]
fn a_loop_that_ends_in_a_return_is_no_early_one() {
    let c = compiled(
        "5356578bf98b470433f685c07e1e8b5c24108b078b0cb051e84300000083c4043bc374108b4704463bf07ce65f5e32c05bc208008b44241485c07419\
         8b178b0cb289088b178b4cb2048948048b178b4cb2088948085f5eb0015bc20800909090b801000000c3",
        &[0x401000, 0x401060],
    );
    let s = c.source(0x401000);
    // if (n > 0) { do { if (part(d[i]) == key) { if (out) { ... } return 1; } i++; } while (i < n); } return 0;
    assert!(s.contains(" > 0) {") && !s.contains(" <= 0) {"), "{s}");
}

/// What's one of two numbers two apart is worked out by the compiler, not the source.
#[test]
fn one_of_two_numbers_is_a_choice() {
    let c =
        compiled("53568b74240c578b7c24145657e81e00000057568bd8e81500000083c41033c93bc30f9dc15f5e5b8d4c09ff8bc1c3908b4424042b442408c3", &[0x401000, 0x401030]);
    let s = c.source(0x401000);
    // int way(int a, int b) { bool c = before(a, b) < before(b, a); return !c ? 1 : -1; }
    assert!(s.contains(" ? 1 : -1") && !s.contains(" - 1"), "{s}");
}

/// The table of a class it's built on is given to an object first, and stays in the code.
#[test]
fn a_table_given_twice_stays() {
    let c = compiled(
        "8bc1c70000904000c7400401000000c38bc1c70004904000c7400402000000c38bc1c7400401000000c7400804904000c7400c02000000c7000c9040\
         00c7400808904000c7401003000000c390909090",
        &[0x401000, 0x401010, 0x401020],
    );
    let s = c.source(0x401020);
    // struct Both : First, Second { int h; Both(); ... }; Both::Both() { h = 3; }
    assert!(s.matches("volatile").count() == 1, "{s}");
}

/// A number in memory that's changed and then given to a call is read there again.
#[test]
fn a_number_just_changed_is_read_again() {
    let c = compiled(
        "538b5c240883fb03568bf1750f6a01e89c00000083c4045e5bc2040085db57740583fb0175248b460450e8810000008bf883c40485ff746d6a02e871\
         00000057893ee86900000083c40883fb05751c8b460485c07e04488946048b4e04518bcee85b0000005f5e5bc2040083fb0675358b46043b067d0440\
         8946048b5604528bcee83a00000084c0751b8d9b000000008b7e044f8bc7508bce897e04e81f00000084c074eb5f5e5bc204009090909090b8010000\
         00c3909090909090909090908b4424048901c20400",
        &[0x401000, 0x4010b0, 0x4010c0],
    );
    let s = c.source(0x401000);
    // void Page::back(int way) { ... if (way == 6) { ... if (!at(n)) do { n--; } while (!at(n)); ... }
    let last = s.lines().rfind(|l| l.contains("sub_004010c0(")).unwrap_or_default();
    assert!(last.contains("while (") && last.contains("this->field_4"), "{s}");
}

/// A checked read of an array that's at an address of its own is such a function too.
#[test]
fn a_checked_read_of_a_global_is_a_function() {
    let c = compiled(
        "83ec0c56578b7c241885ff8bf17c053b7e047c258d44240850c744240c01000000c744241000000000c744241409000000e86a00000083c4048b0e8d\
         04b95f5e83c40cc204009090909090909090909083ec0c568b74241485f67c083b35449040007c258d44240450c744240801000000c744240c000000\
         00c744241009000000e81a00000083c4048b0d409040008b14b152e81800000083c4045e83c40cc3b801000000c390909090909090909090b8010000\
         00c3",
        &[0x401000, 0x401050, 0x4010a0, 0x4010b0],
    );
    let s = c.source(0x401050);
    // int &at(int i) { if (i < 0 || i >= n) { Err e; ... complain(&e); } return d[i]; } ... part(all.at(k));
    assert!(s.contains("H0 *)DAT_00409040)->then("), "{s}");
}

/// A walk along a list reads the next through the one it's at, not through a copy.
#[test]
fn a_walk_reads_through_where_it_is() {
    let c = compiled("8b4424048b48048a511184d2750e8bff8bc18b48048a511184d274f4c3909090", &[0x401000]);
    let s = c.source(0x401000);
    // while (a->r->nil == 0) a = a->r; return a;
    assert!(s.contains("while (a1->field_4->field_11 == 0) {") && s.contains("a1 = a1->field_4;") && !s.contains("do {"), "{s}");
}

/// Addresses that go up by an element, and a number that counts down, were an index.
#[test]
fn a_loop_over_arrays_has_an_index() {
    let c = compiled(
        "8b4424088b48048b542404890ac390905355578b7c24108b1f85db8be9895c24107e375633f683c7048da424000000008b45048d4c30045751e8c2ff\
         ffff83c40883c61883c7184b75e68b55048b4424145e5f5d89025bc204008b4d045f5d89195bc204009090909090909090909090",
        &[0x401000, 0x401010],
    );
    let s = c.source(0x401010);
    // for (int i = 0; i < n; i++) put(&d->e[i], &from->e[i]); d->n = n;
    let index = s.lines().find(|l| l.contains("sub_00401000(") && l.contains(" * 24")).unwrap_or_default();
    assert!(index.matches(" * 24").count() == 2 && s.contains("while (") && !s.contains("- 1"), "{s}");
    assert!(s.lines().filter(|l| l.trim().starts_with("this->field_4->field_0 = ")).count() == 1, "what comes after it is there once: {s}");
}

/// What a call hands back in room of its caller's is a value, there until the expression ends.
#[test]
fn a_structure_handed_back_is_a_value() {
    let c = compiled(
        "8b5424088bc18b4c240489088b4c240c895004894808c20c00909090909090908b018b51080fafc0568b71048bce0fafce03c18bca0fafca03c15ec3\
         909090908b4424088b4808568b7424108b5608578b7e0403ca8b500403d78b38033e8b44240c89385f8950048948085ec39090908b4424088b48088b\
         5004568b742410570fafce0fafd68b388b44240c0faffe89385f8950048948085ec39090909090908b44240483ec185356578bf1508d5e108d4c2410\
         53518d7e04e8b2ffffff508d5424285752e876ffffff8b108bcf89118b50048951048b4008578941088d4c24345351e858ffffff8b48088b50048b00\
         8bf80faff88bc20fafc28bd10fafd183c42403f803fa897e1c5f5e5b83c418c204009090909090909090909090909090",
        &[0x401000, 0x401020, 0x401040, 0x401070, 0x4010a0],
    );
    let s = c.source(0x4010a0);
    // at = plus(at, times(way, t)); len = plus(way, at).square();
    assert!(s.contains("&sub_00401040(") && s.contains("&sub_00401070(") && !s.contains("*(S12 *)") && s.contains("Data_00401040 sub_00401040("), "{s}");
    assert!(s.contains("this->field_4 = sub_00401040("), "what's given back is put there: {s}");
    assert!(s.lines().any(|l| l.contains("&sub_00401040(") && l.matches("->field_").count() > 2), "{s}");
}

/// An address that goes up before the index does is the source's own; after it, the compiler's.
#[test]
fn an_address_that_goes_up_first_is_the_sources() {
    let c = compiled(
        "56578b7c241433d285ff7e268b74240c8b4c2410d94104d84e04d906d809dec1d85e0cdfe0f6c4057b0d4283c10c3bd77ce25f33c05ec35fb8010000\
         005ec390568b74241033d285f6577e268b7c240c8b4c2410d94104d84f04d907d809dec1d85f0cdfe0f6c4057b0d83c10c423bd67ce25f33c05ec35f\
         b8010000005ec390",
        &[0x401000, 0x401040],
    );
    let s = c.source(0x401000);
    // for (i = 0; i < n; i++) if (v[i].y * p->n.y + v[i].x * p->n.x < p->d) return 1;
    assert!(s.contains(" * 12") && !s.contains(" + 12") && !s.contains(" - 4"), "{s}");
    let s = c.source(0x401040);
    // for (i = 0; i < n; v++, i++) if (v->y * p->n.y + v->x * p->n.x < p->d) return 1;
    assert!(!s.contains(" * 12") && s.contains(" + 12"), "{s}");
}

/// The compiler leaves out the states of a constructor's parts when nothing it calls throws.
#[test]
fn parts_are_known_without_their_states() {
    let mut c = compiled(
        "56576a248bf1e8150100008bf8893e33c0b909000000f3ab8b0683c404c700010000008b0e5f8bc6c7410c010000005ec39090909090909090909090\
         9090909056576a188bf1e8d50000008bf8893e33c0b906000000f3ab8b0683c404c700010000008b0e5f8bc6c7410c010000005ec390909090909090\
         909090909090909064a1000000006aff6808114000506489250000000056576a248bf1e8800000008bf8893e33c0b909000000f3ab8b06c700010000\
         008b0ec7410c010000006a18e85b0000008bf8897e0483c40833c0b906000000f3ab8b56048b4c2408c702010000008b4604c7400c010000005f8bc6\
         64890d000000005e83c40cc3909090908b4dece928000000b808904000e92e00000090909090909090909090909090908b44240403c0c39090909090\
         90909090c70100000000c3909090909090909090b801000000c3",
        &[0x401000, 0x401040, 0x401080, 0x401120, 0x401130, 0x401140],
    );
    c.guards.insert(0x401108, ExceptionTable { unwind: vec![(-1, 0x401100)], ..ExceptionTable::default() });
    let s = c.source(0x401080);
    // template<class T> struct P { P() { p = get(sizeof(T)); memset(p, 0, sizeof(T)); p->n = 1; p->c = 1; } ~P(); }; struct H { P<X> x; P<Y> y; };
    let (parts, body) = s.split_once("struct C_00401080").unwrap_or_default();
    assert!(parts.contains("Made_00401130::Made_00401130()") && parts.contains("sub_00401120(36)") && body.contains("sub_00401120(24)"), "{s}");
    assert!(!body.contains("sub_00401120(36)") && body.contains("if (0) throw 0;"), "{s}");
}

/// What fills the middle of a part before the rest of it is a part of that part.
#[test]
fn a_part_of_a_part_has_its_own_constructor() {
    let mut c = compiled(
        "8bc133c9c7401410000000c74010e0104000890889480489480889480cc390908bc133c9c70000904000c7402010000000c7401ce010400089480c89\
         4810894814894818894808894804894824c390906aff68c810400064a10000000050648925000000005133c0568bf1c7462010000000c7461ce01040\
         0089460c894610894614894618897424048946088946048946245689442414c70604904000894628e84b0000008b4c240c83c4048bc65e64890d0000\
         000083c410c39090909090908b4df0e938000000b810904000e93e0000009090909090909090909090909090b801000000c390909090909090909090\
         b801000000c390909090909090909090c70100000000c3909090909090909090b801000000c3",
        &[0x401000, 0x401020, 0x401050, 0x4010e0, 0x4010f0, 0x401100, 0x401110],
    );
    c.guards.insert(0x4010c8, ExceptionTable { unwind: vec![(-1, 0x4010c0)], ..ExceptionTable::default() });
    let s = c.source(0x401050);
    // struct Base { int m, g; List l; int z; Base() { m = 0; g = 0; z = 0; } ~Base(); }; List() { grow = 16; f = none; d = 0; ... }
    let (inner, outer) = s.split_once("~N0();").unwrap_or_default();
    assert!(inner.contains("struct N0 {") && inner.contains(" = 16;") && !outer.contains(" = 16;") && outer.contains("N0 n;"), "{s}");
}

/// After the call that makes what an object is built on, the rest is the object's own work.
#[test]
fn a_base_made_by_a_call_is_only_that() {
    let mut c = compiled(
        "6aff688810400064a1000000005064892500000000518b442414568bf15089742408e89900000033c9c7060c904000380d00904000894c24107517c6\
         050090400001c7050490400002000000890d089040008b44241c5056894608894e0ce86d0000008b4c241083c4088bc65e64890d0000000083c410c2\
         08009090909090908b4df0e958000000b81c904000e95e0000009090909090909090909090909090568bf1e858000000f644240801740956e85b0000\
         0083c4048bc65ec2040090908b4424048901c2040090909090909090b801000000c390909090909090909090c70100000000c3909090909090909090\
         b801000000c390909090909090909090b801000000c390909090909090909090b801000000c3",
        &[0x401000, 0x4010a0, 0x4010c0, 0x4010d0, 0x4010e0, 0x4010f0, 0x401100, 0x401110],
    );
    c.guards.insert(0x401088, ExceptionTable { unwind: vec![(-1, 0x401080)], ..ExceptionTable::default() });
    let s = c.source(0x401000);
    // Der::Der(int a, int b) : Base(a) { if (!once) { once = 1; .. } x = b; y = 0; more(this, b); }
    let (parts, body) = s.split_once("::C_00401000(").unwrap_or_default();
    assert!(parts.contains("sub_004010c0(") && !parts.contains(" = a2;") && body.contains(" = a2;"), "{s}");
    let base = parts.split_once("struct T0 {").unwrap_or_default().1;
    assert!(!base.contains("DAT_") && body.contains("DAT_"), "the table is the class's: {s}");
}

/// What comes after all of a part is no longer that part's constructor.
#[test]
fn a_whole_part_ends_there() {
    let mut c = compiled(
        "8bc133c9c7401410000000c74010b0104000890889480489480889480cc390906aff68a310400064a100000000506489250000000051568bf1897424\
         04e87e00000033c089442410c7461810000000c74614b010400089460489460889460c89461089461c8b4424185056c644241801894620e858000000\
         8b4c241083c4088bc65e64890d0000000083c410c20400908b4df0e9480000008b4df083c104e94d000000b810904000e953000000909090b8010000\
         00c390909090909090909090c70100000000c3909090909090909090b801000000c390909090909090909090c70100000000c3909090909090909090\
         c70100000000c3909090909090909090b801000000c3",
        &[0x401000, 0x401020, 0x4010b0, 0x4010c0, 0x4010d0, 0x4010e0, 0x4010f0, 0x401100],
    );
    c.guards.insert(0x4010a3, ExceptionTable { unwind: vec![(-1, 0x401090), (0, 0x401098)], ..ExceptionTable::default() });
    let s = c.source(0x401020);
    // D4::D4(int b) : w(0), v(b) { go(this, b); }, with a List that's made before that; w is done before the List is noted
    let (parts, body) = s.split_once("::C_00401020(").unwrap_or_default();
    assert!(parts.contains(" = 16;") && !parts.contains("28)") && !parts.contains("field_1c ="), "{s}");
    assert!(body.contains("field_1c = 0;"), "{s}");
}

/// What's done with a temporary through what its constructor gave back is done by the temporary's own function.
#[test]
fn a_temporary_is_used_through_itself() {
    let mut c = compiled(
        "8b44240483ec2485c074146a038d4c2404e8ea0000008d4c2400e8f100000083c424c3909090909090909090909090908b44240456508bf1e8e30000\
         00e8ee000000508bcee8d60000006a028bcee8ed0000005ec2040090909090909090909064a1000000006aff68e8104000506489250000000083ec24\
         578b7c243885ff7446566a048d4c240ce8c30000008bf0578bcec744243800000000e881000000e88c000000508bcee8740000006a028bcee88b0000\
         008d4c2408c7442434ffffffffe89a0000005e8b4c24285f64890d0000000083c430c39090909090909090908d4dd0e978000000b808904000e97e00\
         00009090909090909090909090909090ff018bc1c20400909090909090909090ff098b01c39090909090909090909090ff018b442404c20400909090\
         90909090b801000000c390909090909090909090ff018b442404c2040090909090909090ff018bc1c20400909090909090909090ff098b01c3909090\
         9090909090909090b801000000c3",
        &[0x401000, 0x401030, 0x401060, 0x401100, 0x401110, 0x401120, 0x401130, 0x401140, 0x401150, 0x401160, 0x401170],
    );
    c.guards.insert(0x4010e8, ExceptionTable { unwind: vec![(-1, 0x4010e0)], ..ExceptionTable::default() });
    let s = c.source(0x401060);
    // void say(int a) { if (a) Log3(4).all(a); }, with all() { put(a); put(now()); end(2); }
    let (inner, outer) = s.split_once(")->then_1(").unwrap_or_default();
    assert!(inner.contains("then_1(int a0)") && inner.contains("sub_00401140(2)") && outer.starts_with("a1)"), "{s}");
}

/// Two ways that end with an object each share the destructor's call; each has it back.
#[test]
fn a_shared_destructor_call_is_each_objects() {
    let mut c = compiled(
        "64a1000000008b4c24046aff68d6104000506489250000000081ece80000008d8424fc00000050518d5424506a2852e8ac00000083c41085c07e3868\
         120200008d4c2428c78424e800000000000000e89c0000008d442448508d4c2428c78424f400000000000000e8930000008d4c2424eb286814020000\
         8d4c2404e86f0000006a078d4c2404c78424f400000001000000e8690000008d4c2400c78424f0000000ffffffffe8650000008b8c24e80000006489\
         0d0000000081c4f4000000c38d8d30ffffffe9450000008d8d0cffffffe93a000000b810904000e940000000b801000000c390909090909090909090\
         ff018bc1c20400909090909090909090ff018b442404c2040090909090909090ff098b01c39090909090909090909090b801000000c3",
        &[0x401000, 0x4010e0, 0x4010f0, 0x401100, 0x401110, 0x401120],
    );
    c.guards.insert(0x4010d6, ExceptionTable { unwind: vec![(-1, 0x4010c0), (-1, 0x4010cb)], ..ExceptionTable::default() });
    let s = c.source(0x401000);
    // if (text(b, 40, a, &a + 1) > 0) { b[39] = 0; Log o(530); o.put(b); } else { Log o(532); o.put(7); }
    assert!(s.contains("(530") && s.contains("(532"), "{s}");
    assert!(!s.contains("// State"), "both are objects: {s}");
}

/// What the compiler still had in a register of what it put in an object is read from the object.
#[test]
fn a_new_object_has_what_was_put_in_it() {
    let mut c = compiled(
        "8bc18b4c2404c700009040008b1181fa0090400074048910ff02c204009090906aff68b810400064a1000000005064892500000000518b4424148b00\
         b9009040003bc1890c2474078bc8890424ff00909090909090c744240c000000008b510c6a0552e86800000083c40885c0740b6a068d4c2404e86600\
         00008b4424008b480c5651e86800000083c4048d4c24048bf0c7442410ffffffffe8620000008b4c24088bc65e64890d0000000083c410c38d4df0e9\
         48000000b818904000e94e00000090909090909090909090909090908b4424042b442408c390909090909090ff018b442404c2040090909090909090\
         b801000000c390909090909090909090ff098b01c39090909090909090909090b801000000c3",
        &[0x401000, 0x401020, 0x4010d0, 0x4010e0, 0x4010f0, 0x401100, 0x401110],
    );
    c.guards.insert(0x4010b8, ExceptionTable { unwind: vec![(-1, 0x4010b0)], ..ExceptionTable::default() });
    let s = c.source(0x401020);
    // The compiler has it in ecx too when the object is there, and goes on with that.
    // Str s(a); if (same(s.p[3], 5)) s.add(6); return find(s.p[3]);
    let (make, body) = s.split_once("Class_00401020::").or_else(|| s.split_once("int sub_00401020(")).unwrap_or_default();
    assert!(make.contains("__forceinline Made_004010e0::Made_004010e0(") && make.contains("!= &DAT_00409000"), "{s}");
    assert!(!body.contains("DAT_00409000") && !s.contains("// State"), "{s}");
}

/// A `new` whose result is given back.
#[test]
fn a_new_object_is_given_back() {
    let mut c = compiled(
        "6aff687b10400064a100000000506489250000000051566a7c8bf1e88002000083c4048944240485c0c744241000000000741c8b0e6aff518bc8e871\
         0200005e8b4c240464890d0000000083c410c38b4c240833c05e64890d0000000083c410c39090909090909090909090909090908b45f050e8470200\
         0059c3b808904000e94b02000090909090909090909090906aff680b11400064a100000000506489250000000051568bf18a460c84c074396a14e8e9\
         01000083c4048944240485c0c744241000000000741a8bc8e80f0200008946045e8b4c240464890d0000000083c410c333c08946048b4c24085e6489\
         0d0000000083c410c3909090909090908b45f050e8b701000059c3b82c904000e9bb01000090909090909090909090906aff68ab11400064a1000000\
         00506489250000000051568bf18a460c84c074376a14e85901000083c4048944240485c0c74424100000000074118bc8e87f010000c7442410ffffff\
         ffeb0e33c0c7442410ffffffffeb0233c06a03894604e86d0100008b4c240c83c4045e64890d0000000083c410c3909090909090909090908b45f050\
         e81701000059c3b850904000e91b010000909090909090909090909064a1000000006aff6896124000506489250000000056578b7c241883ff038bf1\
         7e3c6a7ce8b700000083c4048944241885c0c74424100000000074168b0e6a01518bc8e8a8000000c7442410ffffffffeb4033c0c7442410ffffffff\
         eb3475306a7ce87900000083c4048944241885c0c74424100100000074d88b166a02528bc8e86a000000c7442410ffffffffeb0233c057894608e895\
         0000006a04e88e0000008b4c241083c4085f64890d000000005e83c40cc2040090909090909090908b450450e83700000059c38b450450e82c000000\
         59c3b87c904000e930000000b801000000c390909090909090909090ff018bc1c20800909090909090909090b801000000c390909090909090909090\
         b801000000c390909090909090909090ff018bc1c39090909090909090909090b801000000c3",
        &[0x401000, 0x401090, 0x401120, 0x4011c0, 0x4012a0, 0x4012b0, 0x4012c0, 0x4012d0, 0x4012e0, 0x4012f0],
    );
    c.guards.insert(0x40107b, ExceptionTable { unwind: vec![(-1, 0x401070)], ..ExceptionTable::default() });
    c.guards.insert(0x40110b, ExceptionTable { unwind: vec![(-1, 0x401100)], ..ExceptionTable::default() });
    c.guards.insert(0x4011ab, ExceptionTable { unwind: vec![(-1, 0x4011a0)], ..ExceptionTable::default() });
    c.guards.insert(0x401296, ExceptionTable { unwind: vec![(-1, 0x401280), (-1, 0x40128b)], ..ExceptionTable::default() });
    let s = c.source(0x401000);
    // T* Q::make() { return new T(a, -1); }
    assert!(s.contains("return (int)new C_004012b0("), "{s}");
}

/// What follows a `new` may be done apart for when there's no memory.
#[test]
fn what_follows_a_new_is_done_once() {
    let mut c = compiled(
        "6aff687b10400064a100000000506489250000000051566a7c8bf1e88002000083c4048944240485c0c744241000000000741c8b0e6aff518bc8e871\
         0200005e8b4c240464890d0000000083c410c38b4c240833c05e64890d0000000083c410c39090909090909090909090909090908b45f050e8470200\
         0059c3b808904000e94b02000090909090909090909090906aff680b11400064a100000000506489250000000051568bf18a460c84c074396a14e8e9\
         01000083c4048944240485c0c744241000000000741a8bc8e80f0200008946045e8b4c240464890d0000000083c410c333c08946048b4c24085e6489\
         0d0000000083c410c3909090909090908b45f050e8b701000059c3b82c904000e9bb01000090909090909090909090906aff68ab11400064a1000000\
         00506489250000000051568bf18a460c84c074376a14e85901000083c4048944240485c0c74424100000000074118bc8e87f010000c7442410ffffff\
         ffeb0e33c0c7442410ffffffffeb0233c06a03894604e86d0100008b4c240c83c4045e64890d0000000083c410c3909090909090909090908b45f050\
         e81701000059c3b850904000e91b010000909090909090909090909064a1000000006aff6896124000506489250000000056578b7c241883ff038bf1\
         7e3c6a7ce8b700000083c4048944241885c0c74424100000000074168b0e6a01518bc8e8a8000000c7442410ffffffffeb4033c0c7442410ffffffff\
         eb3475306a7ce87900000083c4048944241885c0c74424100100000074d88b166a02528bc8e86a000000c7442410ffffffffeb0233c057894608e895\
         0000006a04e88e0000008b4c241083c4085f64890d000000005e83c40cc2040090909090909090908b450450e83700000059c38b450450e82c000000\
         59c3b87c904000e930000000b801000000c390909090909090909090ff018bc1c20800909090909090909090b801000000c390909090909090909090\
         b801000000c390909090909090909090ff018bc1c39090909090909090909090b801000000c3",
        &[0x401000, 0x401090, 0x401120, 0x4011c0, 0x4012a0, 0x4012b0, 0x4012c0, 0x4012d0, 0x4012e0, 0x4012f0],
    );
    c.guards.insert(0x40107b, ExceptionTable { unwind: vec![(-1, 0x401070)], ..ExceptionTable::default() });
    c.guards.insert(0x40110b, ExceptionTable { unwind: vec![(-1, 0x401100)], ..ExceptionTable::default() });
    c.guards.insert(0x4011ab, ExceptionTable { unwind: vec![(-1, 0x4011a0)], ..ExceptionTable::default() });
    c.guards.insert(0x401296, ExceptionTable { unwind: vec![(-1, 0x401280), (-1, 0x40128b)], ..ExceptionTable::default() });
    let s = c.source(0x401090);
    // if (on) { u = new U; }
    assert!(s.contains("new C_004012e0") && s.matches("field_4 = ").count() == 1 && !s.contains("sub_004012a0(20)"), "{s}");
}

/// Two `new`s that share what's done without memory.
#[test]
fn two_news_share_nothing() {
    let mut c = compiled(
        "6aff687b10400064a100000000506489250000000051566a7c8bf1e88002000083c4048944240485c0c744241000000000741c8b0e6aff518bc8e871\
         0200005e8b4c240464890d0000000083c410c38b4c240833c05e64890d0000000083c410c39090909090909090909090909090908b45f050e8470200\
         0059c3b808904000e94b02000090909090909090909090906aff680b11400064a100000000506489250000000051568bf18a460c84c074396a14e8e9\
         01000083c4048944240485c0c744241000000000741a8bc8e80f0200008946045e8b4c240464890d0000000083c410c333c08946048b4c24085e6489\
         0d0000000083c410c3909090909090908b45f050e8b701000059c3b82c904000e9bb01000090909090909090909090906aff68ab11400064a1000000\
         00506489250000000051568bf18a460c84c074376a14e85901000083c4048944240485c0c74424100000000074118bc8e87f010000c7442410ffffff\
         ffeb0e33c0c7442410ffffffffeb0233c06a03894604e86d0100008b4c240c83c4045e64890d0000000083c410c3909090909090909090908b45f050\
         e81701000059c3b850904000e91b010000909090909090909090909064a1000000006aff6896124000506489250000000056578b7c241883ff038bf1\
         7e3c6a7ce8b700000083c4048944241885c0c74424100000000074168b0e6a01518bc8e8a8000000c7442410ffffffffeb4033c0c7442410ffffffff\
         eb3475306a7ce87900000083c4048944241885c0c74424100100000074d88b166a02528bc8e86a000000c7442410ffffffffeb0233c057894608e895\
         0000006a04e88e0000008b4c241083c4085f64890d000000005e83c40cc2040090909090909090908b450450e83700000059c38b450450e82c000000\
         59c3b87c904000e930000000b801000000c390909090909090909090ff018bc1c20800909090909090909090b801000000c390909090909090909090\
         b801000000c390909090909090909090ff018bc1c39090909090909090909090b801000000c3",
        &[0x401000, 0x401090, 0x401120, 0x4011c0, 0x4012a0, 0x4012b0, 0x4012c0, 0x4012d0, 0x4012e0, 0x4012f0],
    );
    c.guards.insert(0x40107b, ExceptionTable { unwind: vec![(-1, 0x401070)], ..ExceptionTable::default() });
    c.guards.insert(0x40110b, ExceptionTable { unwind: vec![(-1, 0x401100)], ..ExceptionTable::default() });
    c.guards.insert(0x4011ab, ExceptionTable { unwind: vec![(-1, 0x4011a0)], ..ExceptionTable::default() });
    c.guards.insert(0x401296, ExceptionTable { unwind: vec![(-1, 0x401280), (-1, 0x40128b)], ..ExceptionTable::default() });
    let s = c.source(0x4011c0);
    // if (k > 3) n = new T(a, 1); else if (k == 3) n = new T(a, 2); else n = 0;
    assert!(s.matches("new C_004012b0(").count() == 2 && !s.contains("goto"), "{s}");
}

/// A `new` whose constructor gets an object by value.
#[test]
fn a_new_object_gets_one_by_value() {
    let mut c = compiled(
        "6aff688b10400064a1000000005064892500000000515356576a7c8bd9e81e0100008bf083c4048974240c8b7c242033c03bf089442418741657518b\
         cc896424286a04e8080100008bcee81101000057c744241cffffffff8903e8110100008b4c241483c4045f5e64890d000000005b83c410c204009090\
         90909090909090908b45f050e8f700000059c3b808904000e9fb00000090909090909090909090906aff682811400064a10000000050648925000000\
         0051538b5c24185633f685db578bf97e43568d442424508bcfe8ce000000518d5424248bcc8964241052c744242000000000e8c50000008bcfe8ce00\
         00008d4c2420c7442418ffffffffe8cd000000463bf37cbd8b4c24105f5e64890d000000005b83c410c20400909090908d4d04e9a8000000b82c9040\
         00e95e0000009090909090909090909090909090b801000000c390909090909090909090ff018bc1c20400909090909090909090ff018bc1c2080090\
         9090909090909090b801000000c390909090909090909090b801000000c390909090909090909090b801000000c390909090909090909090ff018b44\
         2404c2080090909090909090ff018bc1c20400909090909090909090ff018b442404c2040090909090909090ff098b01c3",
        &[0x401000, 0x4010a0, 0x401140, 0x401150, 0x401160, 0x401170, 0x401180, 0x401190, 0x4011a0, 0x4011b0, 0x4011c0, 0x4011d0],
    );
    c.guards.insert(0x40108b, ExceptionTable { unwind: vec![(-1, 0x401080)], ..ExceptionTable::default() });
    c.guards.insert(0x401128, ExceptionTable { unwind: vec![(-1, 0x401120)], ..ExceptionTable::default() });
    let s = c.source(0x401000);
    // t = new T(Str(4), k);
    assert!(s.contains("new C_00401160(") && !s.contains("if ("), "{s}");
}

/// What makes an object comes before room for an argument that's a copy of it.
#[test]
fn an_object_passed_on_is_made_first() {
    let mut c = compiled(
        "6aff688b10400064a1000000005064892500000000515356576a7c8bd9e81e0100008bf083c4048974240c8b7c242033c03bf089442418741657518b\
         cc896424286a04e8080100008bcee81101000057c744241cffffffff8903e8110100008b4c241483c4045f5e64890d000000005b83c410c204009090\
         90909090909090908b45f050e8f700000059c3b808904000e9fb00000090909090909090909090906aff682811400064a10000000050648925000000\
         0051538b5c24185633f685db578bf97e43568d442424508bcfe8ce000000518d5424248bcc8964241052c744242000000000e8c50000008bcfe8ce00\
         00008d4c2420c7442418ffffffffe8cd000000463bf37cbd8b4c24105f5e64890d000000005b83c410c20400909090908d4d04e9a8000000b82c9040\
         00e95e0000009090909090909090909090909090b801000000c390909090909090909090ff018bc1c20400909090909090909090ff018bc1c2080090\
         9090909090909090b801000000c390909090909090909090b801000000c390909090909090909090b801000000c390909090909090909090ff018b44\
         2404c2080090909090909090ff018bc1c20400909090909090909090ff018b442404c2040090909090909090ff098b01c3",
        &[0x401000, 0x4010a0, 0x401140, 0x401150, 0x401160, 0x401170, 0x401180, 0x401190, 0x4011a0, 0x4011b0, 0x4011c0, 0x4011d0],
    );
    c.guards.insert(0x40108b, ExceptionTable { unwind: vec![(-1, 0x401080)], ..ExceptionTable::default() });
    c.guards.insert(0x401128, ExceptionTable { unwind: vec![(-1, 0x401120)], ..ExceptionTable::default() });
    let s = c.source(0x4010a0);
    // for (int i = 0; i < n; i++) { Str s = at(i); put(s); }
    assert!(has(&s, "o") && !s.contains("// State"), "{s}");
}

/// A string that's known is compared in bytes by `strcmp`, where `memcmp` takes words.
#[test]
fn a_known_string_is_compared_as_one() {
    let mut c = compiled(
        "8b4424045356be0090400083c00c8bff8a108a1e8aca3ad3752884c974168a50018a5e018aca3ad3751883c00283c60284c975dc33c033c985c00f94\
         c15e5b8bc1c31bc083d8ff33c985c00f94c15e5b8bc1c390909090909090909090909090568b7424085783c60c33c0bf0c904000b90a000000f3a65f\
         0f94c05ec3909090",
        &[0x401000, 0x401060],
    );
    c.data = b"<console>\0\0\0<console>\0".to_vec();
    let s = c.source(0x401060);
    // int is(R* r) { return strcmp(r->t, "<console>") == 0; }
    assert!(s.contains("strcmp(") && !s.contains("memcmp"), "{s}");
}

/// The linker keeps one of the functions with the same code. Where the compiler gave each place the
/// address itself, those were different ones.
#[test]
fn functions_the_linker_put_together_are_told_apart() {
    let mut c = Code::default();
    let same = plain(&mut c);
    let apart = c.function();
    // mov [ecx], same; mov [ecx+4], same; ret
    c.put(&[0xc7, 0x01]).put(&same.to_le_bytes()).put(&[0xc7, 0x41, 0x04]).put(&same.to_le_bytes()).put(&[0xc3]);
    let once = c.function();
    // mov eax, same; mov [ecx], eax; mov [ecx+4], eax; ret
    c.put(&[0xb8]).put(&same.to_le_bytes()).put(&[0x89, 0x01, 0x89, 0x41, 0x04, 0xc3]);
    let other = format!("of_sub_{same:08x}_1");
    assert!(c.source(apart).contains(&format!("(int){other};")), "{}", c.source(apart));
    assert_eq!(craft_anything_decompile::score::address_in(&other), Some(same));
    assert!(!c.source(once).contains(&other), "{}", c.source(once));
}

/// A structure copied through a reference: its first word is read before the pointer moves on to it.
#[test]
fn a_structure_is_copied_through_a_pointer() {
    let c = compiled(
        "56578bf16a448dbed400000057e82e0000008b078b483883c03881c6c8000000890e8b50048956048b40086a00894608e81b00000083c4045f5ec390\
         90909090ff018b442404c2080090909090909090b801000000c3",
        &[0x401000, 0x401040, 0x401050],
    );
    let s = c.source(0x401000);
    // const S &x = *(S *)((int)p.o + 56); S &t = s; t = x;
    assert!(s.matches("(S12 *)").count() == 2 && !s.contains("field_4 ="), "{s}");
}

/// A result that's wanted by a call is made in its arguments, though the object is found after it.
#[test]
fn a_result_among_arguments_is_no_variable() {
    let c = compiled(
        "83ec0c566a0068000020c1680000a0c28bf1e879000000d95c240483c4046a008d442410508bcee8740000008bc8e87d0000005e83c40cc390909090\
         9090909083ec10565768000020c1680000a0c28bf1e83a000000d95c241083c4088bcee83c0000008b7c2408578bf0e85000000083c40450576a008d\
         442418508bcee82d0000005f5e83c410c390909090909090d9442404d8442408c390909090909090ff018b01c39090909090909090909090ff018b44\
         2404c2100090909090909090b801000000c3",
        &[0x401000, 0x401040, 0x401090, 0x4010a0, 0x4010b0, 0x4010c0],
    );
    let s = c.source(0x401000);
    // at()->turn(&o, 0, chance(-80.0f, -10.0f), 0);
    let call = s.lines().find(|l| l.contains("sub_004010b0(") && !l.starts_with("struct")).unwrap_or_default();
    assert!(call.contains("sub_004010a0()") && call.contains("sub_00401090("), "{s}");
}

/// A register cleared before a byte is put in it is how one's passed for a parameter of its size; an `int` is widened by `movzx`.
#[test]
fn a_byte_is_passed_for_a_byte() {
    let c = compiled(
        "568bf18b0e33c08a460450518bcee83d0000008b166a22528bcee8310000005ec39090909090909090909090909090908b0150e82800000083e82a83\
         c404f7d81bc0c390909090909090909090909090ff018b442404c20800909090909090908b4424042b442408c3",
        &[0x401000, 0x401030, 0x401050, 0x401060],
    );
    let s = c.source(0x401000);
    // put(a, u); put(a, 34);
    assert!(s.contains("sub_00401050(int, unsigned char)") || s.contains("sub_00401050(int, char)"), "{s}");
}

/// `x == 42 ? 0 : -1` is worked out without a branch.
#[test]
fn all_or_nothing_is_a_choice() {
    let c = compiled(
        "568bf18b0e33c08a460450518bcee83d0000008b166a22528bcee8310000005ec39090909090909090909090909090908b0150e82800000083e82a83\
         c404f7d81bc0c390909090909090909090909090ff018b442404c20800909090909090908b4424042b442408c3",
        &[0x401000, 0x401030, 0x401050, 0x401060],
    );
    let s = c.source(0x401030);
    // return f(a) == 42 ? 0 : -1;
    assert!(s.contains("== 42 ? 0 : -1"), "{s}");
}

/// Objects that virtual calls hand back, each made into an argument of a call in the same chain: they end in
/// another order than the compiler counts them in, and no call before takes the room made for one.
#[test]
fn virtual_results_are_passed_in_a_chain() {
    let mut c = compiled(
        "568bf16a018d4e0cc70604000000e89d0300008b4424088b4c240c894604894e088bc65ec208009090909090909090908b442404568bf1508d4e0ce8\
         800300008bc65ec204009090909090909090909064a1000000006aff68f0114000506489250000000083ec30568bf18b0657ff1083f8070f842f0100\
         008b166a018bceff12518bcc896424185051e84103000083c4088b168d442414508bcec744244c00000000ff5208518bcc896424206a016a226a2251\
         8bc8c644245c01e8200300008b168d442414508bcec644245002ff5204518bcc896424286a016a226a22518bc8c644246003e8f5020000b804000000\
         6a018d4c243c8844245489442430e8ad020000c744243010904000c744243403000000680c9040008d4c243cc644245406e89a0200008d4c242ce8c1\
         0200008bf868089040008d4f0cc644245008e87d0200008bcfe8a60200008bf868049040008d4f0cc644244c0be8620200008bcfe88b0200008bf868\
         009040008d4f0ce84c0200008bcfe8850200008d4c241cc64424400ae8870200008d4c2408c644244009e8890200008d4c240cc7442440ffffffffe8\
         780200008b46048b4c24385f64890d000000005e83c43cc3909090908b4dcce9580200008d4dc8e9500200008b4dd0e9480200008d4dc4e940020000\
         8b4dd4e9380200008d4dd8e920020000b874904000e93602000090909090909064a1000000006aff6868134000506489250000000083ec2c568bf18b\
         460485c0570f84f90000008b066a018d4c2410518bceff5008518bd4896424186a016a226a22528bc8c744245400000000e88e0100008b4e088b018d\
         54241052c644244801ff5004518bcc896424206a016a226a22518bc8c644245802e8620100006a018d4c2434c644244c03c744242804000000e81a01\
         0000c744242810904000c744242c03000000680c9040008d4c2434c644244c05e8070100008d4c2424e82e0100008bf868089040008d4f0cc6442448\
         07e8ea0000008bcfe8130100008bf868009040008d4f0ce8d40000008bcfe80d0100008d4c2418c644243c06e80f0100008d4c2408c644243c00e811\
         0100008d4c240cc744243cffffffffe8000100008b46048b4c24345f64890d000000005e83c438c39090909090909090909090908d4dcce9d8000000\
         8b4dd0e9d00000008d4dc8e9c80000008b4dd4e9c00000008d4dd8e9a8000000b8d0904000e9be000000909090909090909090909090909053568bf1\
         8b4e0c578b7e108d047f8d5cc1048b4e088b11ff520c3b43087203897e048b46045f5e5bc390909090909090ff018bc1c20400909090909090909090\
         ff018b442404c2040090909090909090b801000000c390909090909090909090ff018b442404c2100090909090909090ff018b442404c20400909090\
         90909090ff018b442404c2040090909090909090c70100000000c7411800000000c39090ff098b01c39090909090909090909090b801000000c3",
        &[0x401000, 0x401030, 0x401050, 0x401200, 0x401380, 0x4013b0, 0x4013c0, 0x4013d0, 0x4013e0, 0x4013f0, 0x401400, 0x401410, 0x401420, 0x401430],
    );
    c.guards.insert(
        0x4011f0,
        ExceptionTable {
            unwind: vec![
                (-1, 0x4011c0),
                (0, 0x4011c8),
                (1, 0x4011d0),
                (2, 0x4011d8),
                (3, 0x4011e0),
                (4, 0x4011e8),
                (3, 0x4011e8),
                (1, 0x4011e8),
                (7, 0x4011d8),
                (-1, 0x4011d8),
                (9, 0x4011e8),
                (10, 0x4011c8),
            ],
            ..ExceptionTable::default()
        },
    );
    c.guards.insert(
        0x401368,
        ExceptionTable {
            unwind: vec![(-1, 0x401340), (0, 0x401348), (1, 0x401350), (2, 0x401358), (3, 0x401360), (2, 0x401360), (0, 0x401360), (6, 0x401350)],
            ..ExceptionTable::default()
        },
    );
    let s = c.source(0x401050);
    // Log("f", 3).add(name().quoted(..)).add(sort().quoted(..)).add(number(kind())).send(1);
    let chain = s.lines().find(|l| l.contains("sub_00401400(1)")).unwrap_or_default();
    assert_eq!(chain.matches("sub_004013f0(").count(), 3, "{s}");
    assert_eq!(chain.matches("sub_004013e0(").count(), 2, "{s}");
    assert!(!s.contains("not where it ends") && !s.contains("where it is not there"), "{s}");
}

/// What's read for only the object of the call that makes an argument is read there.
#[test]
fn the_object_of_a_passed_result_is_read_in_place() {
    let mut c = compiled(
        "568bf16a018d4e0cc70604000000e89d0300008b4424088b4c240c894604894e088bc65ec208009090909090909090908b442404568bf1508d4e0ce8\
         800300008bc65ec204009090909090909090909064a1000000006aff68f0114000506489250000000083ec30568bf18b0657ff1083f8070f842f0100\
         008b166a018bceff12518bcc896424185051e84103000083c4088b168d442414508bcec744244c00000000ff5208518bcc896424206a016a226a2251\
         8bc8c644245c01e8200300008b168d442414508bcec644245002ff5204518bcc896424286a016a226a22518bc8c644246003e8f5020000b804000000\
         6a018d4c243c8844245489442430e8ad020000c744243010904000c744243403000000680c9040008d4c243cc644245406e89a0200008d4c242ce8c1\
         0200008bf868089040008d4f0cc644245008e87d0200008bcfe8a60200008bf868049040008d4f0cc644244c0be8620200008bcfe88b0200008bf868\
         009040008d4f0ce84c0200008bcfe8850200008d4c241cc64424400ae8870200008d4c2408c644244009e8890200008d4c240cc7442440ffffffffe8\
         780200008b46048b4c24385f64890d000000005e83c43cc3909090908b4dcce9580200008d4dc8e9500200008b4dd0e9480200008d4dc4e940020000\
         8b4dd4e9380200008d4dd8e920020000b874904000e93602000090909090909064a1000000006aff6868134000506489250000000083ec2c568bf18b\
         460485c0570f84f90000008b066a018d4c2410518bceff5008518bd4896424186a016a226a22528bc8c744245400000000e88e0100008b4e088b018d\
         54241052c644244801ff5004518bcc896424206a016a226a22518bc8c644245802e8620100006a018d4c2434c644244c03c744242804000000e81a01\
         0000c744242810904000c744242c03000000680c9040008d4c2434c644244c05e8070100008d4c2424e82e0100008bf868089040008d4f0cc6442448\
         07e8ea0000008bcfe8130100008bf868009040008d4f0ce8d40000008bcfe80d0100008d4c2418c644243c06e80f0100008d4c2408c644243c00e811\
         0100008d4c240cc744243cffffffffe8000100008b46048b4c24345f64890d000000005e83c438c39090909090909090909090908d4dcce9d8000000\
         8b4dd0e9d00000008d4dc8e9c80000008b4dd4e9c00000008d4dd8e9a8000000b8d0904000e9be000000909090909090909090909090909053568bf1\
         8b4e0c578b7e108d047f8d5cc1048b4e088b11ff520c3b43087203897e048b46045f5e5bc390909090909090ff018bc1c20400909090909090909090\
         ff018b442404c2040090909090909090b801000000c390909090909090909090ff018b442404c2100090909090909090ff018b442404c20400909090\
         90909090ff018b442404c2040090909090909090c70100000000c7411800000000c39090ff098b01c39090909090909090909090b801000000c3",
        &[0x401000, 0x401030, 0x401050, 0x401200, 0x401380, 0x4013b0, 0x4013c0, 0x4013d0, 0x4013e0, 0x4013f0, 0x401400, 0x401410, 0x401420, 0x401430],
    );
    c.guards.insert(
        0x4011f0,
        ExceptionTable {
            unwind: vec![
                (-1, 0x4011c0),
                (0, 0x4011c8),
                (1, 0x4011d0),
                (2, 0x4011d8),
                (3, 0x4011e0),
                (4, 0x4011e8),
                (3, 0x4011e8),
                (1, 0x4011e8),
                (7, 0x4011d8),
                (-1, 0x4011d8),
                (9, 0x4011e8),
                (10, 0x4011c8),
            ],
            ..ExceptionTable::default()
        },
    );
    c.guards.insert(
        0x401368,
        ExceptionTable {
            unwind: vec![(-1, 0x401340), (0, 0x401348), (1, 0x401350), (2, 0x401358), (3, 0x401360), (2, 0x401360), (0, 0x401360), (6, 0x401350)],
            ..ExceptionTable::default()
        },
    );
    let s = c.source(0x401200);
    // Log("f", 3).add(in->name().quoted(..)).add(sort().quoted(..)).send(1);
    let chain = s.lines().find(|l| l.contains("sub_00401400(1)")).unwrap_or_default();
    assert_eq!(chain.matches("sub_004013f0(").count(), 2, "{s}");
    assert!(chain.contains("this)->field_8"), "{s}");
}

/// A place in a list worked out before a call and used after it was kept in the source.
#[test]
fn a_place_worked_out_before_a_call_is_kept() {
    let mut c = compiled(
        "568bf16a018d4e0cc70604000000e89d0300008b4424088b4c240c894604894e088bc65ec208009090909090909090908b442404568bf1508d4e0ce8\
         800300008bc65ec204009090909090909090909064a1000000006aff68f0114000506489250000000083ec30568bf18b0657ff1083f8070f842f0100\
         008b166a018bceff12518bcc896424185051e84103000083c4088b168d442414508bcec744244c00000000ff5208518bcc896424206a016a226a2251\
         8bc8c644245c01e8200300008b168d442414508bcec644245002ff5204518bcc896424286a016a226a22518bc8c644246003e8f5020000b804000000\
         6a018d4c243c8844245489442430e8ad020000c744243010904000c744243403000000680c9040008d4c243cc644245406e89a0200008d4c242ce8c1\
         0200008bf868089040008d4f0cc644245008e87d0200008bcfe8a60200008bf868049040008d4f0cc644244c0be8620200008bcfe88b0200008bf868\
         009040008d4f0ce84c0200008bcfe8850200008d4c241cc64424400ae8870200008d4c2408c644244009e8890200008d4c240cc7442440ffffffffe8\
         780200008b46048b4c24385f64890d000000005e83c43cc3909090908b4dcce9580200008d4dc8e9500200008b4dd0e9480200008d4dc4e940020000\
         8b4dd4e9380200008d4dd8e920020000b874904000e93602000090909090909064a1000000006aff6868134000506489250000000083ec2c568bf18b\
         460485c0570f84f90000008b066a018d4c2410518bceff5008518bd4896424186a016a226a22528bc8c744245400000000e88e0100008b4e088b018d\
         54241052c644244801ff5004518bcc896424206a016a226a22518bc8c644245802e8620100006a018d4c2434c644244c03c744242804000000e81a01\
         0000c744242810904000c744242c03000000680c9040008d4c2434c644244c05e8070100008d4c2424e82e0100008bf868089040008d4f0cc6442448\
         07e8ea0000008bcfe8130100008bf868009040008d4f0ce8d40000008bcfe80d0100008d4c2418c644243c06e80f0100008d4c2408c644243c00e811\
         0100008d4c240cc744243cffffffffe8000100008b46048b4c24345f64890d000000005e83c438c39090909090909090909090908d4dcce9d8000000\
         8b4dd0e9d00000008d4dc8e9c80000008b4dd4e9c00000008d4dd8e9a8000000b8d0904000e9be000000909090909090909090909090909053568bf1\
         8b4e0c578b7e108d047f8d5cc1048b4e088b11ff520c3b43087203897e048b46045f5e5bc390909090909090ff018bc1c20400909090909090909090\
         ff018b442404c2040090909090909090b801000000c390909090909090909090ff018b442404c2100090909090909090ff018b442404c20400909090\
         90909090ff018b442404c2040090909090909090c70100000000c7411800000000c39090ff098b01c39090909090909090909090b801000000c3",
        &[0x401000, 0x401030, 0x401050, 0x401200, 0x401380, 0x4013b0, 0x4013c0, 0x4013d0, 0x4013e0, 0x4013f0, 0x401400, 0x401410, 0x401420, 0x401430],
    );
    c.guards.insert(
        0x4011f0,
        ExceptionTable {
            unwind: vec![
                (-1, 0x4011c0),
                (0, 0x4011c8),
                (1, 0x4011d0),
                (2, 0x4011d8),
                (3, 0x4011e0),
                (4, 0x4011e8),
                (3, 0x4011e8),
                (1, 0x4011e8),
                (7, 0x4011d8),
                (-1, 0x4011d8),
                (9, 0x4011e8),
                (10, 0x4011c8),
            ],
            ..ExceptionTable::default()
        },
    );
    c.guards.insert(
        0x401368,
        ExceptionTable {
            unwind: vec![(-1, 0x401340), (0, 0x401348), (1, 0x401350), (2, 0x401358), (3, 0x401360), (2, 0x401360), (0, 0x401360), (6, 0x401350)],
            ..ExceptionTable::default()
        },
    );
    let s = c.source(0x401380);
    // Item &t = items->all[i]; if (in->size() >= t.c)
    let place = s.find(" * 24)").unwrap_or_else(|| panic!("{s}"));
    assert!(s.find("->call()").is_some_and(|call| place < call), "{s}");
}

/// An object with no state of its own, as nothing can be thrown while it's there, is found by its destructor,
/// and what's worked out from it for a test is written in the test.
#[test]
fn an_object_without_a_state_is_found_by_its_end() {
    let mut c = compiled(
        "8b013d40904000740fff088b018338007e07c70140904000c3e9c201000090906aff64a10000000068f8104000506489250000000083ec085355568b\
         e98b4500578d4c2410518bcdff50048b308b44241083c60833d2bf00904000b905000000f3a60f94c33d409040007414ff088b4424108338007f098d\
         4c2410e86001000084db7407c74504010000008b55008d442414508bcdff520450c744242400000000e84a0100008b44241883c4043d40904000c744\
         2420ffffffff7414ff088b4c24148339007f098d4c2414e8100100008b45048b4c24185f5e5d5b64890d0000000083c414c390909090909090909090\
         8d4df0e908ffffffb810904000e9fe00000090909090909090909090909090906aff68a811400064a100000000506489250000000051568bf18b068d\
         4c2404518bceff50048b5604528bcec744241400000000e8c80000008d4c240483c010518bc8e8c90000008b4424043d409040008b7604c7442410ff\
         ffffff7414ff088b542404833a007f098d4c2404e85f0000008b4c24088bc65e64890d0000000083c410c3909090909090909090909090908d4df0e9\
         58feffffb834904000e94e0000009090909090909090909090909090566a018bf1e8660000008bcee86f000000c706030000005ec390909090909090\
         ff018b01c39090909090909090909090b801000000c390909090909090909090b801000000c390909090909090909090ff018b442404c20400909090\
         90909090ff018b442404c2040090909090909090ff018b442404c2040090909090909090ff018b01c3",
        &[0x401000, 0x401020, 0x401110, 0x4011c0, 0x409040, 0x4011e0, 0x4011f0, 0x401200, 0x401210, 0x401220, 0x401230, 0x401240],
    );
    c.guards.insert(0x4010f8, ExceptionTable { unwind: vec![(-1, 0x4010f0)], ..ExceptionTable::default() });
    c.guards.insert(0x4011a8, ExceptionTable { unwind: vec![(-1, 0x4011a0)], ..ExceptionTable::default() });
    let s = c.source(0x401020);
    // if (strcmp(name().text(), "stat") == 0): the text is outside, so its length is all that shows
    let test = s.lines().find(|l| l.contains("if (memcmp(")).unwrap_or_else(|| panic!("{s}"));
    assert!(test.contains("->call()"), "{s}");
}

/// Part of what a call gives, worked out before the arguments of the next call, was kept in the source.
#[test]
fn part_of_a_result_is_kept_before_arguments() {
    let mut c = compiled(
        "8b013d40904000740fff088b018338007e07c70140904000c3e9c201000090906aff64a10000000068f8104000506489250000000083ec085355568b\
         e98b4500578d4c2410518bcdff50048b308b44241083c60833d2bf00904000b905000000f3a60f94c33d409040007414ff088b4424108338007f098d\
         4c2410e86001000084db7407c74504010000008b55008d442414508bcdff520450c744242400000000e84a0100008b44241883c4043d40904000c744\
         2420ffffffff7414ff088b4c24148339007f098d4c2414e8100100008b45048b4c24185f5e5d5b64890d0000000083c414c390909090909090909090\
         8d4df0e908ffffffb810904000e9fe00000090909090909090909090909090906aff68a811400064a100000000506489250000000051568bf18b068d\
         4c2404518bceff50048b5604528bcec744241400000000e8c80000008d4c240483c010518bc8e8c90000008b4424043d409040008b7604c7442410ff\
         ffffff7414ff088b542404833a007f098d4c2404e85f0000008b4c24088bc65e64890d0000000083c410c3909090909090909090909090908d4df0e9\
         58feffffb834904000e94e0000009090909090909090909090909090566a018bf1e8660000008bcee86f000000c706030000005ec390909090909090\
         ff018b01c39090909090909090909090b801000000c390909090909090909090b801000000c390909090909090909090ff018b442404c20400909090\
         90909090ff018b442404c2040090909090909090ff018b442404c2040090909090909090ff018b01c3",
        &[0x401000, 0x401020, 0x401110, 0x4011c0, 0x409040, 0x4011e0, 0x4011f0, 0x401200, 0x401210, 0x401220, 0x401230, 0x401240],
    );
    c.guards.insert(0x4010f8, ExceptionTable { unwind: vec![(-1, 0x4010f0)], ..ExceptionTable::default() });
    c.guards.insert(0x4011a8, ExceptionTable { unwind: vec![(-1, 0x4011a0)], ..ExceptionTable::default() });
    let s = c.source(0x401110);
    // Item &i = *(lookup(x) + 1); i.add(&s);
    let looked = s.lines().find(|l| l.contains("sub_00401210(") && !l.contains("struct")).unwrap_or_else(|| panic!("{s}"));
    assert!(looked.contains("->field_10") && !looked.contains("sub_00401220"), "{s}");
}

/// Two checks in a row are for the two reads after them, each through the function that checks.
#[test]
fn two_checks_in_a_row_are_for_two_reads() {
    let mut c = compiled(
        "83ec18538b5c242085db568bf17c053b5e047c3c5733c0b9060000008d7c240cf3ab8d44240c50c744241001000000c744241408904000c744241800\
         904000c744241ccd010000e89404000083c4045f8b0e5e8d04995b83c418c2040090909083ec18538b5c242085db568bf17c078b063b58047c3c5733\
         c0b9060000008d7c240cf3ab8d4c240c51c744241001000000c744241408904000c744241800904000c744241c66000000e83204000083c4045f8b16\
         833a017e078bcee8300400008b065e8d4498145b83c418c20400909083ec30538bd98b43405633f63bc68973380f8eac0000005557bdcd0100008bff\
         85f67c053b73407c3633c0b9060000008d7c2410f3ab8d44241050c744241401000000c744241808904000c744241c00904000896c2420e8b4030000\
         83c40485f67c053b73407c3633c0b9060000008d7c2428f3ab8d4c242851c744242c01000000c744243008904000c744243400904000896c2438e875\
         03000083c4048b533c8b04b28b088b04b2518b4804518bcbe87b0300008b4340463bf00f8c5fffffff5f5d5e5b83c430c39090909090909083ec1856\
         8bf1837e40047f3c5733c0b9060000008d7c2408f3ab8d44240850c744240c01000000c744241008904000c744241400904000c7442418cd010000e8\
         fc02000083c4045f8b4e3c8b411085c0740e8b50048b0052508bcee8000300005e83c418c3909090909090909090909083ec1c5356578bf98b47448b\
         48048d774433db85c9897c240c7e7c55bd1400000083fd147c078b0e3b59047c3e33c08d542414b9060000008d7c2414f3ab52c744241801000000c7\
         44241c08904000c744242000904000c744242466000000e86c0200008b7c241483c4048b068338017e078bcee8670200008b0ed9442430d81c29dfe0\
         f6c4057b0d8bd18b42044383c5043bd87c8b5d8b74243053568bcfe85c02000053568bcfe8430200005f5e5b83c41cc2080090909090909090909090\
         a14490400083ec185633f685c0577e5d85f67c043bf07c3f33c0b9060000008d7c2408f3ab8d44240850c744240c01000000c744241008904000c744\
         241400904000c7442418cd010000e8c1010000a14490400083c4048b0d409040008b14b18b4c2424390a740d463bf07ca35f33c05e83c418c385f67c\
         043bf07c3a33c08d542408b9060000008d7c2408f3ab52c744240c01000000c744241008904000c744241400904000c7442418cd010000e85c010000\
         83c404a1409040008b04b05f5e83c418c390909090909090909090908b410485c0740a8b410885c0740332c0c3b001c3909090909090909090909090\
         8b410485c074138b410885c0740c32c033c984c00f94c18ac1c3b00133c984c00f94c18ac1c3909090909090909090908b410485c074138b410885c0\
         740c32c033c984c00f94c18ac1c3b00133c984c00f94c18ac1c3909090909090909090908b410485c074076a00e8f2000000c3908b412483c12085c0\
         74076a00e8df000000c390909090909090909090909090906aff68d614400064a100000000506489250000000051568bf189742404c7442410010000\
         00e8b60000008b465c85c08d4e58c64424100074076a00e8900000008b463085c08d4e2cc7442410ffffffff5e74076a00e8760000008b4c24046489\
         0d0000000083c410c3909090909090908b4df083c10ce965ffffff8b4df083c138e95affffffb824904000e960000000b801000000c3909090909090\
         90909090ff018b01c39090909090909090909090ff018b442404c2080090909090909090ff018b442404c2080090909090909090ff018b442404c204\
         0090909090909090ff018b01c39090909090909090909090b801000000c3",
        &[
            0x401000, 0x401060, 0x4010d0, 0x4011a0, 0x401210, 0x4012d0, 0x4013a0, 0x4013c0, 0x4013f0, 0x401420, 0x401430, 0x401450, 0x4014e0, 0x4014f0,
            0x401500, 0x401510, 0x409040, 0x401520, 0x401530, 0x401540,
        ],
    );
    c.guards.insert(0x4014d6, ExceptionTable { unwind: vec![(-1, 0x4014c0), (0, 0x4014cb)], ..ExceptionTable::default() });
    let s = c.source_as(0x4010d0, ACCESSORS);
    // for (...) two(a.at(i)->y, a.at(i)->x);
    let (inside, rest) = s.rsplit_once("::sub_").unwrap_or_default();
    assert_eq!(rest.matches("->then(").count(), 2, "{s}");
    assert!(inside.contains("< 0 ||") && !rest.contains("sub_004014e0("), "{s}");
}

/// A check of an index that's a number the compiler knew is such a function too.
#[test]
fn a_check_of_a_known_index_is_a_function() {
    let mut c = compiled(
        "83ec18538b5c242085db568bf17c053b5e047c3c5733c0b9060000008d7c240cf3ab8d44240c50c744241001000000c744241408904000c744241800\
         904000c744241ccd010000e89404000083c4045f8b0e5e8d04995b83c418c2040090909083ec18538b5c242085db568bf17c078b063b58047c3c5733\
         c0b9060000008d7c240cf3ab8d4c240c51c744241001000000c744241408904000c744241800904000c744241c66000000e83204000083c4045f8b16\
         833a017e078bcee8300400008b065e8d4498145b83c418c20400909083ec30538bd98b43405633f63bc68973380f8eac0000005557bdcd0100008bff\
         85f67c053b73407c3633c0b9060000008d7c2410f3ab8d44241050c744241401000000c744241808904000c744241c00904000896c2420e8b4030000\
         83c40485f67c053b73407c3633c0b9060000008d7c2428f3ab8d4c242851c744242c01000000c744243008904000c744243400904000896c2438e875\
         03000083c4048b533c8b04b28b088b04b2518b4804518bcbe87b0300008b4340463bf00f8c5fffffff5f5d5e5b83c430c39090909090909083ec1856\
         8bf1837e40047f3c5733c0b9060000008d7c2408f3ab8d44240850c744240c01000000c744241008904000c744241400904000c7442418cd010000e8\
         fc02000083c4045f8b4e3c8b411085c0740e8b50048b0052508bcee8000300005e83c418c3909090909090909090909083ec1c5356578bf98b47448b\
         48048d774433db85c9897c240c7e7c55bd1400000083fd147c078b0e3b59047c3e33c08d542414b9060000008d7c2414f3ab52c744241801000000c7\
         44241c08904000c744242000904000c744242466000000e86c0200008b7c241483c4048b068338017e078bcee8670200008b0ed9442430d81c29dfe0\
         f6c4057b0d8bd18b42044383c5043bd87c8b5d8b74243053568bcfe85c02000053568bcfe8430200005f5e5b83c41cc2080090909090909090909090\
         a14490400083ec185633f685c0577e5d85f67c043bf07c3f33c0b9060000008d7c2408f3ab8d44240850c744240c01000000c744241008904000c744\
         241400904000c7442418cd010000e8c1010000a14490400083c4048b0d409040008b14b18b4c2424390a740d463bf07ca35f33c05e83c418c385f67c\
         043bf07c3a33c08d542408b9060000008d7c2408f3ab52c744240c01000000c744241008904000c744241400904000c7442418cd010000e85c010000\
         83c404a1409040008b04b05f5e83c418c390909090909090909090908b410485c0740a8b410885c0740332c0c3b001c3909090909090909090909090\
         8b410485c074138b410885c0740c32c033c984c00f94c18ac1c3b00133c984c00f94c18ac1c3909090909090909090908b410485c074138b410885c0\
         740c32c033c984c00f94c18ac1c3b00133c984c00f94c18ac1c3909090909090909090908b410485c074076a00e8f2000000c3908b412483c12085c0\
         74076a00e8df000000c390909090909090909090909090906aff68d614400064a100000000506489250000000051568bf189742404c7442410010000\
         00e8b60000008b465c85c08d4e58c64424100074076a00e8900000008b463085c08d4e2cc7442410ffffffff5e74076a00e8760000008b4c24046489\
         0d0000000083c410c3909090909090908b4df083c10ce965ffffff8b4df083c138e95affffffb824904000e960000000b801000000c3909090909090\
         90909090ff018b01c39090909090909090909090ff018b442404c2080090909090909090ff018b442404c2080090909090909090ff018b442404c204\
         0090909090909090ff018b01c39090909090909090909090b801000000c3",
        &[
            0x401000, 0x401060, 0x4010d0, 0x4011a0, 0x401210, 0x4012d0, 0x4013a0, 0x4013c0, 0x4013f0, 0x401420, 0x401430, 0x401450, 0x4014e0, 0x4014f0,
            0x401500, 0x401510, 0x409040, 0x401520, 0x401530, 0x401540,
        ],
    );
    c.guards.insert(0x4014d6, ExceptionTable { unwind: vec![(-1, 0x4014c0), (0, 0x4014cb)], ..ExceptionTable::default() });
    let s = c.source_as(0x4011a0, ACCESSORS);
    // E *e = a.at(4);
    let (inside, rest) = s.rsplit_once("::sub_").unwrap_or_default();
    assert!(inside.contains("< 0 ||") && rest.contains("->then(") && !rest.contains("sub_004014e0("), "{s}");
}

/// A read that checks its index and has what others share copied first is one function, by the index and not by
/// how far the compiler stepped.
#[test]
fn a_checked_read_of_what_is_shared_is_a_function() {
    let mut c = compiled(
        "83ec18538b5c242085db568bf17c053b5e047c3c5733c0b9060000008d7c240cf3ab8d44240c50c744241001000000c744241408904000c744241800\
         904000c744241ccd010000e89404000083c4045f8b0e5e8d04995b83c418c2040090909083ec18538b5c242085db568bf17c078b063b58047c3c5733\
         c0b9060000008d7c240cf3ab8d4c240c51c744241001000000c744241408904000c744241800904000c744241c66000000e83204000083c4045f8b16\
         833a017e078bcee8300400008b065e8d4498145b83c418c20400909083ec30538bd98b43405633f63bc68973380f8eac0000005557bdcd0100008bff\
         85f67c053b73407c3633c0b9060000008d7c2410f3ab8d44241050c744241401000000c744241808904000c744241c00904000896c2420e8b4030000\
         83c40485f67c053b73407c3633c0b9060000008d7c2428f3ab8d4c242851c744242c01000000c744243008904000c744243400904000896c2438e875\
         03000083c4048b533c8b04b28b088b04b2518b4804518bcbe87b0300008b4340463bf00f8c5fffffff5f5d5e5b83c430c39090909090909083ec1856\
         8bf1837e40047f3c5733c0b9060000008d7c2408f3ab8d44240850c744240c01000000c744241008904000c744241400904000c7442418cd010000e8\
         fc02000083c4045f8b4e3c8b411085c0740e8b50048b0052508bcee8000300005e83c418c3909090909090909090909083ec1c5356578bf98b47448b\
         48048d774433db85c9897c240c7e7c55bd1400000083fd147c078b0e3b59047c3e33c08d542414b9060000008d7c2414f3ab52c744241801000000c7\
         44241c08904000c744242000904000c744242466000000e86c0200008b7c241483c4048b068338017e078bcee8670200008b0ed9442430d81c29dfe0\
         f6c4057b0d8bd18b42044383c5043bd87c8b5d8b74243053568bcfe85c02000053568bcfe8430200005f5e5b83c41cc2080090909090909090909090\
         a14490400083ec185633f685c0577e5d85f67c043bf07c3f33c0b9060000008d7c2408f3ab8d44240850c744240c01000000c744241008904000c744\
         241400904000c7442418cd010000e8c1010000a14490400083c4048b0d409040008b14b18b4c2424390a740d463bf07ca35f33c05e83c418c385f67c\
         043bf07c3a33c08d542408b9060000008d7c2408f3ab52c744240c01000000c744241008904000c744241400904000c7442418cd010000e85c010000\
         83c404a1409040008b04b05f5e83c418c390909090909090909090908b410485c0740a8b410885c0740332c0c3b001c3909090909090909090909090\
         8b410485c074138b410885c0740c32c033c984c00f94c18ac1c3b00133c984c00f94c18ac1c3909090909090909090908b410485c074138b410885c0\
         740c32c033c984c00f94c18ac1c3b00133c984c00f94c18ac1c3909090909090909090908b410485c074076a00e8f2000000c3908b412483c12085c0\
         74076a00e8df000000c390909090909090909090909090906aff68d614400064a100000000506489250000000051568bf189742404c7442410010000\
         00e8b60000008b465c85c08d4e58c64424100074076a00e8900000008b463085c08d4e2cc7442410ffffffff5e74076a00e8760000008b4c24046489\
         0d0000000083c410c3909090909090908b4df083c10ce965ffffff8b4df083c138e95affffffb824904000e960000000b801000000c3909090909090\
         90909090ff018b01c39090909090909090909090ff018b442404c2080090909090909090ff018b442404c2080090909090909090ff018b442404c204\
         0090909090909090ff018b01c39090909090909090909090b801000000c3",
        &[
            0x401000, 0x401060, 0x4010d0, 0x4011a0, 0x401210, 0x4012d0, 0x4013a0, 0x4013c0, 0x4013f0, 0x401420, 0x401430, 0x401450, 0x4014e0, 0x4014f0,
            0x401500, 0x401510, 0x409040, 0x401520, 0x401530, 0x401540,
        ],
    );
    c.guards.insert(0x4014d6, ExceptionTable { unwind: vec![(-1, 0x4014c0), (0, 0x4014cb)], ..ExceptionTable::default() });
    let s = c.source_as(0x401210, ACCESSORS | REPEATED);
    // for (i = 0; i < k.size(); i++) if (t < k[i]) break;
    let (inside, rest) = s.rsplit_once("::sub_").unwrap_or_default();
    assert!(inside.contains("< 0 ||") && inside.contains("sub_004014f0("), "{s}");
    assert!(rest.contains("->then(") && !rest.contains("sub_004014f0(") && !rest.contains("+ 4;"), "{s}");
}

/// What says how many there are in an array at an address of its own is that array's.
#[test]
fn how_many_a_global_array_has_is_in_it() {
    let mut c = compiled(
        "83ec18538b5c242085db568bf17c053b5e047c3c5733c0b9060000008d7c240cf3ab8d44240c50c744241001000000c744241408904000c744241800\
         904000c744241ccd010000e89404000083c4045f8b0e5e8d04995b83c418c2040090909083ec18538b5c242085db568bf17c078b063b58047c3c5733\
         c0b9060000008d7c240cf3ab8d4c240c51c744241001000000c744241408904000c744241800904000c744241c66000000e83204000083c4045f8b16\
         833a017e078bcee8300400008b065e8d4498145b83c418c20400909083ec30538bd98b43405633f63bc68973380f8eac0000005557bdcd0100008bff\
         85f67c053b73407c3633c0b9060000008d7c2410f3ab8d44241050c744241401000000c744241808904000c744241c00904000896c2420e8b4030000\
         83c40485f67c053b73407c3633c0b9060000008d7c2428f3ab8d4c242851c744242c01000000c744243008904000c744243400904000896c2438e875\
         03000083c4048b533c8b04b28b088b04b2518b4804518bcbe87b0300008b4340463bf00f8c5fffffff5f5d5e5b83c430c39090909090909083ec1856\
         8bf1837e40047f3c5733c0b9060000008d7c2408f3ab8d44240850c744240c01000000c744241008904000c744241400904000c7442418cd010000e8\
         fc02000083c4045f8b4e3c8b411085c0740e8b50048b0052508bcee8000300005e83c418c3909090909090909090909083ec1c5356578bf98b47448b\
         48048d774433db85c9897c240c7e7c55bd1400000083fd147c078b0e3b59047c3e33c08d542414b9060000008d7c2414f3ab52c744241801000000c7\
         44241c08904000c744242000904000c744242466000000e86c0200008b7c241483c4048b068338017e078bcee8670200008b0ed9442430d81c29dfe0\
         f6c4057b0d8bd18b42044383c5043bd87c8b5d8b74243053568bcfe85c02000053568bcfe8430200005f5e5b83c41cc2080090909090909090909090\
         a14490400083ec185633f685c0577e5d85f67c043bf07c3f33c0b9060000008d7c2408f3ab8d44240850c744240c01000000c744241008904000c744\
         241400904000c7442418cd010000e8c1010000a14490400083c4048b0d409040008b14b18b4c2424390a740d463bf07ca35f33c05e83c418c385f67c\
         043bf07c3a33c08d542408b9060000008d7c2408f3ab52c744240c01000000c744241008904000c744241400904000c7442418cd010000e85c010000\
         83c404a1409040008b04b05f5e83c418c390909090909090909090908b410485c0740a8b410885c0740332c0c3b001c3909090909090909090909090\
         8b410485c074138b410885c0740c32c033c984c00f94c18ac1c3b00133c984c00f94c18ac1c3909090909090909090908b410485c074138b410885c0\
         740c32c033c984c00f94c18ac1c3b00133c984c00f94c18ac1c3909090909090909090908b410485c074076a00e8f2000000c3908b412483c12085c0\
         74076a00e8df000000c390909090909090909090909090906aff68d614400064a100000000506489250000000051568bf189742404c7442410010000\
         00e8b60000008b465c85c08d4e58c64424100074076a00e8900000008b463085c08d4e2cc7442410ffffffff5e74076a00e8760000008b4c24046489\
         0d0000000083c410c3909090909090908b4df083c10ce965ffffff8b4df083c138e95affffffb824904000e960000000b801000000c3909090909090\
         90909090ff018b01c39090909090909090909090ff018b442404c2080090909090909090ff018b442404c2080090909090909090ff018b442404c204\
         0090909090909090ff018b01c39090909090909090909090b801000000c3",
        &[
            0x401000, 0x401060, 0x4010d0, 0x4011a0, 0x401210, 0x4012d0, 0x4013a0, 0x4013c0, 0x4013f0, 0x401420, 0x401430, 0x401450, 0x4014e0, 0x4014f0,
            0x401500, 0x401510, 0x409040, 0x401520, 0x401530, 0x401540,
        ],
    );
    c.guards.insert(0x4014d6, ExceptionTable { unwind: vec![(-1, 0x4014c0), (0, 0x4014cb)], ..ExceptionTable::default() });
    let s = c.source_as(0x4012d0, ACCESSORS);
    // for (i = 0; i < all.n; i++) if (all.at(i)->x == k) return (int)all.at(i);
    let rest = s.rsplit_once("\nint ").unwrap_or_default().1;
    assert!(rest.contains(".then_1(") && rest.contains("DAT_00409040") && !rest.contains("DAT_00409044"), "{s}");
}

/// A result turned round on every way out, a constant too, is another function's, put in place.
#[test]
fn a_result_turned_round_is_of_a_function_within() {
    let mut c = compiled(
        "83ec18538b5c242085db568bf17c053b5e047c3c5733c0b9060000008d7c240cf3ab8d44240c50c744241001000000c744241408904000c744241800\
         904000c744241ccd010000e89404000083c4045f8b0e5e8d04995b83c418c2040090909083ec18538b5c242085db568bf17c078b063b58047c3c5733\
         c0b9060000008d7c240cf3ab8d4c240c51c744241001000000c744241408904000c744241800904000c744241c66000000e83204000083c4045f8b16\
         833a017e078bcee8300400008b065e8d4498145b83c418c20400909083ec30538bd98b43405633f63bc68973380f8eac0000005557bdcd0100008bff\
         85f67c053b73407c3633c0b9060000008d7c2410f3ab8d44241050c744241401000000c744241808904000c744241c00904000896c2420e8b4030000\
         83c40485f67c053b73407c3633c0b9060000008d7c2428f3ab8d4c242851c744242c01000000c744243008904000c744243400904000896c2438e875\
         03000083c4048b533c8b04b28b088b04b2518b4804518bcbe87b0300008b4340463bf00f8c5fffffff5f5d5e5b83c430c39090909090909083ec1856\
         8bf1837e40047f3c5733c0b9060000008d7c2408f3ab8d44240850c744240c01000000c744241008904000c744241400904000c7442418cd010000e8\
         fc02000083c4045f8b4e3c8b411085c0740e8b50048b0052508bcee8000300005e83c418c3909090909090909090909083ec1c5356578bf98b47448b\
         48048d774433db85c9897c240c7e7c55bd1400000083fd147c078b0e3b59047c3e33c08d542414b9060000008d7c2414f3ab52c744241801000000c7\
         44241c08904000c744242000904000c744242466000000e86c0200008b7c241483c4048b068338017e078bcee8670200008b0ed9442430d81c29dfe0\
         f6c4057b0d8bd18b42044383c5043bd87c8b5d8b74243053568bcfe85c02000053568bcfe8430200005f5e5b83c41cc2080090909090909090909090\
         a14490400083ec185633f685c0577e5d85f67c043bf07c3f33c0b9060000008d7c2408f3ab8d44240850c744240c01000000c744241008904000c744\
         241400904000c7442418cd010000e8c1010000a14490400083c4048b0d409040008b14b18b4c2424390a740d463bf07ca35f33c05e83c418c385f67c\
         043bf07c3a33c08d542408b9060000008d7c2408f3ab52c744240c01000000c744241008904000c744241400904000c7442418cd010000e85c010000\
         83c404a1409040008b04b05f5e83c418c390909090909090909090908b410485c0740a8b410885c0740332c0c3b001c3909090909090909090909090\
         8b410485c074138b410885c0740c32c033c984c00f94c18ac1c3b00133c984c00f94c18ac1c3909090909090909090908b410485c074138b410885c0\
         740c32c033c984c00f94c18ac1c3b00133c984c00f94c18ac1c3909090909090909090908b410485c074076a00e8f2000000c3908b412483c12085c0\
         74076a00e8df000000c390909090909090909090909090906aff68d614400064a100000000506489250000000051568bf189742404c7442410010000\
         00e8b60000008b465c85c08d4e58c64424100074076a00e8900000008b463085c08d4e2cc7442410ffffffff5e74076a00e8760000008b4c24046489\
         0d0000000083c410c3909090909090908b4df083c10ce965ffffff8b4df083c138e95affffffb824904000e960000000b801000000c3909090909090\
         90909090ff018b01c39090909090909090909090ff018b442404c2080090909090909090ff018b442404c2080090909090909090ff018b442404c204\
         0090909090909090ff018b01c39090909090909090909090b801000000c3",
        &[
            0x401000, 0x401060, 0x4010d0, 0x4011a0, 0x401210, 0x4012d0, 0x4013a0, 0x4013c0, 0x4013f0, 0x401420, 0x401430, 0x401450, 0x4014e0, 0x4014f0,
            0x401500, 0x401510, 0x409040, 0x401520, 0x401530, 0x401540,
        ],
    );
    c.guards.insert(0x4014d6, ExceptionTable { unwind: vec![(-1, 0x4014c0), (0, 0x4014cb)], ..ExceptionTable::default() });
    let s = c.source(0x4013f0);
    // bool out() { if (p && n) return false; return true; } bool in() { return !out(); } bool has() { return in(); }
    assert!(s.contains("__forceinline char in(") && s.contains("return !(char)"), "{s}");
    assert!(!s.contains("== 0 ?") && s.contains("bool "), "{s}");
}

/// An object whose end is only that of a part of it has that part, which ends itself.
#[test]
fn a_part_that_ends_is_an_object_of_its_own() {
    let mut c = compiled(
        "83ec18538b5c242085db568bf17c053b5e047c3c5733c0b9060000008d7c240cf3ab8d44240c50c744241001000000c744241408904000c744241800\
         904000c744241ccd010000e89404000083c4045f8b0e5e8d04995b83c418c2040090909083ec18538b5c242085db568bf17c078b063b58047c3c5733\
         c0b9060000008d7c240cf3ab8d4c240c51c744241001000000c744241408904000c744241800904000c744241c66000000e83204000083c4045f8b16\
         833a017e078bcee8300400008b065e8d4498145b83c418c20400909083ec30538bd98b43405633f63bc68973380f8eac0000005557bdcd0100008bff\
         85f67c053b73407c3633c0b9060000008d7c2410f3ab8d44241050c744241401000000c744241808904000c744241c00904000896c2420e8b4030000\
         83c40485f67c053b73407c3633c0b9060000008d7c2428f3ab8d4c242851c744242c01000000c744243008904000c744243400904000896c2438e875\
         03000083c4048b533c8b04b28b088b04b2518b4804518bcbe87b0300008b4340463bf00f8c5fffffff5f5d5e5b83c430c39090909090909083ec1856\
         8bf1837e40047f3c5733c0b9060000008d7c2408f3ab8d44240850c744240c01000000c744241008904000c744241400904000c7442418cd010000e8\
         fc02000083c4045f8b4e3c8b411085c0740e8b50048b0052508bcee8000300005e83c418c3909090909090909090909083ec1c5356578bf98b47448b\
         48048d774433db85c9897c240c7e7c55bd1400000083fd147c078b0e3b59047c3e33c08d542414b9060000008d7c2414f3ab52c744241801000000c7\
         44241c08904000c744242000904000c744242466000000e86c0200008b7c241483c4048b068338017e078bcee8670200008b0ed9442430d81c29dfe0\
         f6c4057b0d8bd18b42044383c5043bd87c8b5d8b74243053568bcfe85c02000053568bcfe8430200005f5e5b83c41cc2080090909090909090909090\
         a14490400083ec185633f685c0577e5d85f67c043bf07c3f33c0b9060000008d7c2408f3ab8d44240850c744240c01000000c744241008904000c744\
         241400904000c7442418cd010000e8c1010000a14490400083c4048b0d409040008b14b18b4c2424390a740d463bf07ca35f33c05e83c418c385f67c\
         043bf07c3a33c08d542408b9060000008d7c2408f3ab52c744240c01000000c744241008904000c744241400904000c7442418cd010000e85c010000\
         83c404a1409040008b04b05f5e83c418c390909090909090909090908b410485c0740a8b410885c0740332c0c3b001c3909090909090909090909090\
         8b410485c074138b410885c0740c32c033c984c00f94c18ac1c3b00133c984c00f94c18ac1c3909090909090909090908b410485c074138b410885c0\
         740c32c033c984c00f94c18ac1c3b00133c984c00f94c18ac1c3909090909090909090908b410485c074076a00e8f2000000c3908b412483c12085c0\
         74076a00e8df000000c390909090909090909090909090906aff68d614400064a100000000506489250000000051568bf189742404c7442410010000\
         00e8b60000008b465c85c08d4e58c64424100074076a00e8900000008b463085c08d4e2cc7442410ffffffff5e74076a00e8760000008b4c24046489\
         0d0000000083c410c3909090909090908b4df083c10ce965ffffff8b4df083c138e95affffffb824904000e960000000b801000000c3909090909090\
         90909090ff018b01c39090909090909090909090ff018b442404c2080090909090909090ff018b442404c2080090909090909090ff018b442404c204\
         0090909090909090ff018b01c39090909090909090909090b801000000c3",
        &[
            0x401000, 0x401060, 0x4010d0, 0x4011a0, 0x401210, 0x4012d0, 0x4013a0, 0x4013c0, 0x4013f0, 0x401420, 0x401430, 0x401450, 0x4014e0, 0x4014f0,
            0x401500, 0x401510, 0x409040, 0x401520, 0x401530, 0x401540,
        ],
    );
    c.guards.insert(0x4014d6, ExceptionTable { unwind: vec![(-1, 0x4014c0), (0, 0x4014cb)], ..ExceptionTable::default() });
    let s = c.source(0x401450);
    // struct M { int h[8]; L l; }; ~L() { if (n != 0) grow(0); }
    let part = s.split("struct E").nth(1).unwrap_or_else(|| panic!("{s}"));
    assert!(part.split("};").next().is_some_and(|p| p.contains("~E")) && part.contains("int w[8];"), "{s}");
}

/// What's read into the register it's read through was in a variable.
#[test]
fn what_is_read_through_its_own_register_was_kept() {
    let c = compiled(
        "a1409040008b4010568b70186a01e82d00000056e82700000083c4085ec3909090909090909090909090909090909090909090909090909090909090909090908b442404c3",
        &[0x401000, 0x401040],
    );
    // mov eax, [g]; mov eax, [eax+16]; mov esi, [eax+24]
    let (plain, kept) = (c.source(0x401000), c.source_as(0x401000, SAME));
    assert!(kept.matches(" = ").count() > plain.matches(" = ").count(), "{kept}");
}

/// What's read into a register only to be compared with another was in a variable.
#[test]
fn what_is_read_to_be_compared_was_kept() {
    let c = compiled(
        "568b74240856e83500000083c4048b40243bc67e0956e83500000083c4045ec390909090909090909090909090909090909090909090909090909090909090908b442404c390909090909090909090908b442404c3",
        &[0x401000, 0x401040, 0x401050],
    );
    // mov eax, [eax+36]; cmp eax, esi
    let s = c.source(0x401000);
    let test = s.lines().find(|l| l.contains("if (")).unwrap_or_default();
    assert!(!test.contains("->") && !test.contains("36"), "{s}");
}

/// What has a call's object in it, read into a register of its own before anything is passed, was in a variable.
#[test]
fn what_has_the_object_in_it_was_kept() {
    let c = compiled(
        "51a1409040008b40106a038d4c2404518d4810e82800000059c390909090909090909090909090909090909090909090909090909090909090909090909090908b01c20800",
        &[0x401000, 0x401040],
    );
    // mov eax, [g]; mov eax, [eax+16]; push 3; lea ecx, [local]; push ecx; lea ecx, [eax+16]; call
    let s = c.source(0x401000);
    let call = s.lines().find(|l| l.contains("sub_00401040(") && !l.contains("struct")).unwrap_or_default();
    assert!(call.contains("field_10.sub_00401040(") && !call.contains("DAT_"), "{s}");
}

/// What's only ever `this`, put back in a register, is `this`.
#[test]
fn what_is_only_ever_this_is_this() {
    let mut c = compiled(
        "83ec18538b5c242085db568bf17c053b5e047c3c5733c0b9060000008d7c240cf3ab8d44240c50c744241001000000c744241408904000c744241800\
         904000c744241ccd010000e89404000083c4045f8b0e5e8d04995b83c418c2040090909083ec18538b5c242085db568bf17c078b063b58047c3c5733\
         c0b9060000008d7c240cf3ab8d4c240c51c744241001000000c744241408904000c744241800904000c744241c66000000e83204000083c4045f8b16\
         833a017e078bcee8300400008b065e8d4498145b83c418c20400909083ec30538bd98b43405633f63bc68973380f8eac0000005557bdcd0100008bff\
         85f67c053b73407c3633c0b9060000008d7c2410f3ab8d44241050c744241401000000c744241808904000c744241c00904000896c2420e8b4030000\
         83c40485f67c053b73407c3633c0b9060000008d7c2428f3ab8d4c242851c744242c01000000c744243008904000c744243400904000896c2438e875\
         03000083c4048b533c8b04b28b088b04b2518b4804518bcbe87b0300008b4340463bf00f8c5fffffff5f5d5e5b83c430c39090909090909083ec1856\
         8bf1837e40047f3c5733c0b9060000008d7c2408f3ab8d44240850c744240c01000000c744241008904000c744241400904000c7442418cd010000e8\
         fc02000083c4045f8b4e3c8b411085c0740e8b50048b0052508bcee8000300005e83c418c3909090909090909090909083ec1c5356578bf98b47448b\
         48048d774433db85c9897c240c7e7c55bd1400000083fd147c078b0e3b59047c3e33c08d542414b9060000008d7c2414f3ab52c744241801000000c7\
         44241c08904000c744242000904000c744242466000000e86c0200008b7c241483c4048b068338017e078bcee8670200008b0ed9442430d81c29dfe0\
         f6c4057b0d8bd18b42044383c5043bd87c8b5d8b74243053568bcfe85c02000053568bcfe8430200005f5e5b83c41cc2080090909090909090909090\
         a14490400083ec185633f685c0577e5d85f67c043bf07c3f33c0b9060000008d7c2408f3ab8d44240850c744240c01000000c744241008904000c744\
         241400904000c7442418cd010000e8c1010000a14490400083c4048b0d409040008b14b18b4c2424390a740d463bf07ca35f33c05e83c418c385f67c\
         043bf07c3a33c08d542408b9060000008d7c2408f3ab52c744240c01000000c744241008904000c744241400904000c7442418cd010000e85c010000\
         83c404a1409040008b04b05f5e83c418c390909090909090909090908b410485c0740a8b410885c0740332c0c3b001c3909090909090909090909090\
         8b410485c074138b410885c0740c32c033c984c00f94c18ac1c3b00133c984c00f94c18ac1c3909090909090909090908b410485c074138b410885c0\
         740c32c033c984c00f94c18ac1c3b00133c984c00f94c18ac1c3909090909090909090908b410485c074076a00e8f2000000c3908b412483c12085c0\
         74076a00e8df000000c390909090909090909090909090906aff68d614400064a100000000506489250000000051568bf189742404c7442410010000\
         00e8b60000008b465c85c08d4e58c64424100074076a00e8900000008b463085c08d4e2cc7442410ffffffff5e74076a00e8760000008b4c24046489\
         0d0000000083c410c3909090909090908b4df083c10ce965ffffff8b4df083c138e95affffffb824904000e960000000b801000000c3909090909090\
         90909090ff018b01c39090909090909090909090ff018b442404c2080090909090909090ff018b442404c2080090909090909090ff018b442404c204\
         0090909090909090ff018b01c39090909090909090909090b801000000c3",
        &[
            0x401000, 0x401060, 0x4010d0, 0x4011a0, 0x401210, 0x4012d0, 0x4013a0, 0x4013c0, 0x4013f0, 0x401420, 0x401430, 0x401450, 0x4014e0, 0x4014f0,
            0x401500, 0x401510, 0x409040, 0x401520, 0x401530, 0x401540,
        ],
    );
    c.guards.insert(0x4014d6, ExceptionTable { unwind: vec![(-1, 0x4014c0), (0, 0x4014cb)], ..ExceptionTable::default() });
    let s = c.source(0x401210);
    // put(v, i); two(v, i); after a loop that had no register for it
    assert!(!s.contains(" = this;") && s.contains("\n    sub_"), "{s}");
}

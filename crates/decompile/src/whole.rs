//! A program of nothing but what was made: each function's object as the compiler made it, the
//! program's data written out as an object, and the library's own files, for the toolchain's own
//! linker to put together. Everything is found by name there, so a name that stands for two things,
//! or a function that comes out right and calls the wrong one, shows as soon as the program runs.

use crate::image::Image;
use crate::image::{u16_at, u32_at};
use crate::join::{Names, Whole};
use crate::object::Object;
use crate::program::Program;
use crate::score::address_in;
use crate::split::Split;
use craft_anything_platform::process::Process;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};

const DIR32: u16 = 6;
const DIR32NB: u16 = 7;
const REL32: u16 = 0x14;
const CODE: u32 = 0x6050_0020;
const DATA: u32 = 0xc050_0040;
const ZEROES: u32 = 0xc050_0080;
const WORDS: u32 = 0xc030_0040;
/// How a symbol is for all to see.
const EXTERNAL: u8 = 2;

/// A library's function: what its own object has for it, and the object.
#[derive(Debug, Clone)]
pub struct Known {
    pub at: u32,
    pub name: String,
    pub object: Vec<u8>,
}

/// What the linker is given.
#[derive(Debug, Default)]
pub struct Kit {
    /// The functions' objects, by the functions', with their names made the program's.
    pub objects: Vec<(u32, Vec<u8>)>,
    /// The program's data, its lists of what runs first, and what it imports.
    pub rest: Vec<u8>,
    /// What the original has where, by the name it has for the linker.
    pub names: BTreeMap<String, u32>,
    /// Functions left out, and why.
    pub left: BTreeMap<u32, String>,
    /// Names nothing is known of, with how many objects have each: they do nothing.
    pub nothing: BTreeMap<String, usize>,
    /// Places in the library's part of the program that the objects use and nothing names.
    pub unnamed: BTreeSet<u32>,
}

#[derive(Default)]
struct Section {
    name: &'static str,
    flags: u32,
    bytes: Vec<u8>,
    size: u32,
    places: Vec<(u32, String, u16)>,
}

/// An object file being written.
#[derive(Default)]
struct Writer {
    sections: Vec<Section>,
    /// Names, each with its section and how far in.
    names: BTreeMap<String, (usize, u32)>,
}

impl Writer {
    fn section(&mut self, name: &'static str, flags: u32) -> usize {
        self.sections.push(Section { name, flags, ..Section::default() });
        self.sections.len() - 1
    }

    fn write(&self) -> Vec<u8> {
        let mut index: BTreeMap<&str, u32> = BTreeMap::new();
        let used = self.sections.iter().flat_map(|s| s.places.iter().map(|p| p.1.as_str()));
        for n in self.names.keys().map(String::as_str).chain(used) {
            let next = index.len() as u32;
            index.entry(n).or_insert(next);
        }
        let mut at = 20 + 40 * self.sections.len();
        let mut heads = Vec::new();
        let mut body = Vec::new();
        for s in &self.sections {
            // More than the record has room for: the first of them says how many there are.
            let many = s.places.len() >= 0xffff;
            let mut h = [0u8; 40];
            h[..s.name.len()].copy_from_slice(s.name.as_bytes());
            let size = if s.bytes.is_empty() { s.size } else { s.bytes.len() as u32 };
            h[16..20].copy_from_slice(&size.to_le_bytes());
            if !s.bytes.is_empty() {
                h[20..24].copy_from_slice(&(at as u32).to_le_bytes());
                body.extend(&s.bytes);
                at += s.bytes.len();
            }
            if !s.places.is_empty() {
                h[24..28].copy_from_slice(&(at as u32).to_le_bytes());
                let mut put = |off: u32, sym: u32, kind: u16| {
                    body.extend(off.to_le_bytes());
                    body.extend(sym.to_le_bytes());
                    body.extend(kind.to_le_bytes());
                    at += 10;
                };
                if many {
                    put(s.places.len() as u32 + 1, 0, 0);
                }
                for (off, n, kind) in &s.places {
                    put(*off, index[n.as_str()], *kind);
                }
            }
            h[32..34].copy_from_slice(&(if many { 0xffff } else { s.places.len() as u16 }).to_le_bytes());
            h[36..40].copy_from_slice(&(s.flags | if many { 0x0100_0000 } else { 0 }).to_le_bytes());
            heads.extend(h);
        }
        let mut out = Vec::new();
        out.extend(0x14cu16.to_le_bytes());
        out.extend((self.sections.len() as u16).to_le_bytes());
        out.extend([0; 4]);
        out.extend((at as u32).to_le_bytes());
        out.extend((index.len() as u32).to_le_bytes());
        out.extend([0; 4]);
        out.extend(heads);
        out.extend(body);
        let mut order: Vec<(&str, u32)> = index.into_iter().collect();
        order.sort_by_key(|o| o.1);
        let mut strings = vec![0u8; 4];
        for (n, _) in order {
            out.extend([0; 4]);
            out.extend((strings.len() as u32).to_le_bytes());
            strings.extend(n.bytes());
            strings.push(0);
            let (section, value) = self.names.get(n).map_or((0, 0), |(s, v)| (*s as u16 + 1, *v));
            out.extend(value.to_le_bytes());
            out.extend(section.to_le_bytes());
            out.extend([0, 0, EXTERNAL, 0]);
        }
        let n = strings.len() as u32;
        strings[..4].copy_from_slice(&n.to_le_bytes());
        out.extend(strings);
        out
    }
}

/// The name of what the original has at an address.
pub fn name_of(at: u32) -> String {
    format!("_at_{at:08x}")
}

/// What the library's objects say is where: each place the linker filled in for one of its functions
/// has the address of what the object names there.
pub fn library_names(p: &Program, known: &[Known]) -> BTreeMap<u32, String> {
    let mut out: BTreeMap<u32, String> = known.iter().map(|k| (k.at, k.name.clone())).collect();
    for k in known {
        let Some(o) = Whole::read(&k.object) else { continue };
        let Some(f) = o.symbols.values().find(|y| y.name == k.name && y.section > 0) else { continue };
        let Some(part) = o.parts.get(&f.section) else { continue };
        let own = o.symbols.values().filter(|y| y.section == f.section && y.value > f.value && y.class == EXTERNAL).map(|y| y.value).min().unwrap_or(part.size);
        for (off, sym, kind) in part.places.iter().filter(|p| (f.value..own).contains(&p.0)) {
            let (Some(y), Some(add)) = (o.symbols.get(sym), u32_at(part.bytes, *off as usize)) else { continue };
            let place = k.at + off - f.value;
            let Some(word) = p.image.u32(place) else { continue };
            let to = match *kind {
                DIR32 => word,
                REL32 => word.wrapping_add(place + 4),
                _ => continue,
            };
            if y.class == EXTERNAL && !y.name.starts_with("__imp_") && y.name != "__except_list" && p.image.mapped(to.wrapping_sub(add)) {
                out.entry(to.wrapping_sub(add)).or_insert_with(|| y.name.clone());
            }
        }
    }
    out
}

/// What writes down which functions ran, four times a second and as the program ends: whatever plays
/// a recording may end the program itself. In C, for the project's own compiler.
const LAST: &str = r#"
typedef unsigned long D;
typedef void *H;
__declspec(dllimport) H __stdcall CreateFileA(const char *, D, D, void *, D, D, H);
__declspec(dllimport) int __stdcall WriteFile(H, const void *, D, D *, void *);
__declspec(dllimport) int __stdcall CloseHandle(H);
__declspec(dllimport) H __stdcall GetCurrentProcess(void);
__declspec(dllimport) int __stdcall TerminateProcess(H, unsigned);
__declspec(dllimport) H __stdcall CreateThread(void *, D, D (__stdcall *)(void *), void *, D, D *);
__declspec(dllimport) void __stdcall Sleep(D);
extern unsigned char craft_seen[];
extern D craft_count;
static void craft_write(void)
{
    D n;
    H f = CreateFileA("craft-seen.bin", 0x40000000, 3, 0, 4, 0x80, 0);
    if (f != (H)-1) {
        WriteFile(f, craft_seen, craft_count, &n, 0);
        CloseHandle(f);
    }
}
static void __stdcall craft_end(unsigned code)
{
    craft_write();
    TerminateProcess(GetCurrentProcess(), code);
}
static D __stdcall craft_now_and_then(void *p)
{
    for (;;) {
        Sleep(250);
        craft_write();
    }
}
static int craft_start(void)
{
    D n;
    CreateThread(0, 0, craft_now_and_then, 0, 0, &n);
    return 0;
}
void (__stdcall *craft_exit)(unsigned) = craft_end;
#pragma data_seg(".CRT$XIU")
int (*craft_begin)(void) = craft_start;
#pragma data_seg()
"#;

/// The file a watched program leaves where it was run: a byte for each function, 1 when it ran.
pub const SEEN: &str = "craft-seen.bin";

/// A program linked from its functions' objects, with nothing of the original's code in it.
#[derive(Debug, Default)]
pub struct Linked {
    pub kit: Kit,
    /// What the linker said, and whether it was done.
    pub said: String,
    pub done: bool,
    /// The functions of a watched one, in the order [`SEEN`] has them.
    pub watched: Vec<u32>,
}

/// Link `made`, each function's object, into a program at `out` with the toolchain's own linker and
/// libraries. `watch`: have it note each function that runs, in [`SEEN`].
pub fn link(s: &Split, made: &[(u32, Vec<u8>)], out: &std::path::Path, watch: bool) -> Result<Linked, String> {
    let mut libraries = s.libraries.clone();
    let mut done = Linked { kit: kit(s, made, &libraries), ..Linked::default() };
    // What a library's function is called says what those it calls are.
    while libraries.look(&s.program, &done.kit.unnamed, 5) > 0 {
        done.kit = kit(s, made, &libraries);
    }
    let more = if watch { watched(s, &mut done)? } else { Vec::new() };
    let work = out.with_extension("link");
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).map_err(|e| format!("{}: {e}", work.display()))?;
    let mut said = format!(
        "/NOLOGO /OUT:\"{}\" /MAP:\"{}\" /BASE:{:#x} /FIXED /SUBSYSTEM:WINDOWS /OPT:NOREF /OPT:NOICF /NODEFAULTLIB /FORCE:UNRESOLVED\n",
        out.display(),
        out.with_extension("map").display(),
        s.program.image.base
    );
    let mut put = |name: String, b: &[u8]| {
        said.push_str(&format!("{name}\n"));
        std::fs::write(work.join(&name), b).map_err(|e| format!("{name}: {e}"))
    };
    for (k, b) in more.iter().enumerate() {
        put(format!("watch{k}.obj"), b)?;
    }
    put("rest.obj".into(), &done.kit.rest)?;
    for (e, b) in &done.kit.objects {
        put(format!("{e:08x}.obj"), b)?;
    }
    for f in &libraries.files {
        said.push_str(&format!("\"{}\"\n", f.display()));
    }
    said.push_str("kernel32.lib user32.lib gdi32.lib advapi32.lib ole32.lib winmm.lib uuid.lib\n");
    std::fs::write(work.join("all.rsp"), said).map_err(|e| e.to_string())?;
    let bin = s.compiler.program.with_file_name("LINK.EXE");
    let libs: Vec<String> = s.compiler.include.iter().filter_map(|i| Some(i.parent()?.join("lib").display().to_string())).collect();
    let ran = Process::new(&bin)
        .arg("@all.rsp")
        .cwd(&work)
        .env("LIB", libs.join(";"))
        .timeout(std::time::Duration::from_secs(600))
        .run()
        .map_err(|e| format!("{}: {}", bin.display(), e.message))?;
    done.said = ran.stdout_text();
    done.done = out.is_file();
    Ok(done)
}

/// Where everything of the original's is in a program linked at `out`, a line each: `original new`,
/// with `c` after it for a function that has other code. For what finds its way in the original by
/// address.
pub fn places(s: &Split, l: &Linked, made: &[(u32, Vec<u8>)], out: &std::path::Path) -> String {
    // The original's own, and what came out the same.
    let is_same = |m: &&(u32, Vec<u8>)| {
        Whole::read(&m.1).is_some_and(|w| w.symbols.values().any(|y| y.name == name_of(m.0)))
            || Object::read(m.1.clone()).is_some_and(|o| s.score(m.0, &o).is_some_and(|n| n.exact))
    };
    let same: BTreeSet<u32> = made.iter().filter(is_same).map(|m| m.0).collect();
    let text = std::fs::read_to_string(out.with_extension("map")).unwrap_or_default();
    let mut places: BTreeMap<u32, String> = BTreeMap::new();
    // A watched function is called where it notes that it ran, and its code is somewhere else.
    let mut codes: BTreeMap<u32, u32> = BTreeMap::new();
    for l_ in text.lines() {
        let p: Vec<&str> = l_.split_whitespace().collect();
        if let [_, name, at, ..] = p[..]
            && let Some(old) = l.kit.names.get(name)
            && at.len() == 8
        {
            let other = s.program.functions.contains_key(old) && !same.contains(old) && (name.starts_with("_at_") || name.starts_with(RAN));
            if name.starts_with(RAN) {
                let Ok(code) = u32::from_str_radix(at, 16) else { continue };
                codes.insert(*old, code);
                if !other {
                    places.entry(old + 1).or_insert_with(|| format!("{:x} {:x}\n", old + 1, code + 1));
                }
                continue;
            }
            places.insert(*old, format!("{old:x} {at}{}\n", if other { " c" } else { "" }));
        }
    }
    // Calls in a function that has other code are where they were, in it.
    for (e, b) in made.iter().filter(|m| !same.contains(&m.0) && s.shapes.protos.get(&m.0).is_none_or(|p| p.chosen == 0)) {
        let own = || places.get(e).and_then(|l| u32::from_str_radix(l.split_whitespace().nth(1)?, 16).ok());
        let new = codes.get(e).copied().or_else(own);
        let (Some(new), Some(f)) = (new, s.program.functions.get(e)) else { continue };
        let Some(c) = Object::read(b.clone()).and_then(|o| s.compiled(*e, &o)) else { continue };
        for (was, is) in crate::things::calls(f, &s.target(*e), &c).into_iter().filter(|c| c.0 > 0) {
            places.insert(e + was, format!("{:x} {:x}\n", e + was, new + is));
            places.entry(e + was + 5).or_insert_with(|| format!("{:x} {:x} c\n", e + was + 5, new + is + 5));
        }
    }
    places.into_values().collect()
}

/// What a watched function's own code is called.
const RAN: &str = "_ran_";

/// Have each function of `l` note that it ran before it does: the objects that go with that.
fn watched(s: &Split, l: &mut Linked) -> Result<Vec<Vec<u8>>, String> {
    let unit = crate::compiler::Unit { text: LAST.into(), cpp: false };
    let made = s.compiler.compile(&[unit]).pop().ok_or("nothing was compiled")?.map_err(|f| format!("{:?}", f.errors))?;
    let end = Whole::read(made.bytes())
        .and_then(|o| renamed(made.bytes(), &o, &mut |y| (y.name == "_craft_exit").then(|| ("__imp__ExitProcess@4".to_string(), None))))
        .ok_or("its object can't be read")?;
    let mut w = Writer::default();
    let (text, data) = (w.section(".text$seen", CODE), w.section(".data$seen", DATA));
    for (e, b) in &mut l.kit.objects {
        let own = name_of(*e);
        let inner = format!("{RAN}{e:08x}");
        let Some(o) = Whole::read(b) else { continue };
        if !o.symbols.values().any(|y| y.name == own && y.section > 0) {
            continue;
        }
        let Some(new) = renamed(b, &o, &mut |y| (y.name == own && y.section > 0).then(|| (inner.clone(), None))) else { continue };
        *b = new;
        // mov byte ptr [seen + k], 1; jmp to it
        let at = w.sections[text].bytes.len() as u32;
        let k = l.watched.len() as u32;
        w.sections[text].bytes.extend([0xc6, 0x05]);
        w.sections[text].bytes.extend(k.to_le_bytes());
        w.sections[text].bytes.extend([1, 0xe9, 0, 0, 0, 0]);
        w.sections[text].places.extend([(at + 2, "_craft_seen".to_string(), DIR32), (at + 8, inner, REL32)]);
        l.kit.names.insert(format!("{RAN}{e:08x}"), *e);
        w.names.insert(own, (text, at));
        l.watched.push(*e);
    }
    let n = l.watched.len() as u32;
    w.sections[data].bytes.extend(n.to_le_bytes());
    w.sections[data].bytes.resize(4 + n as usize, 0);
    w.names.insert("_craft_count".into(), (data, 0));
    w.names.insert("_craft_seen".into(), (data, 4));
    Ok(vec![end, w.write()])
}

/// Names that are no place in a program: numbers a linker puts in.
const IS_LINKERS: [&str; 2] = ["__except_list", "__fltused"];

/// An object with the original's address in the name of each thing `place` knows the address of.
pub fn by_place(object: &[u8], place: &dyn Fn(&str) -> Option<u32>) -> Option<Vec<u8>> {
    // What the linker itself says the place of stays: that's no address of the original's.
    renamed(object, &Whole::read(object)?, &mut |y| {
        (!IS_LINKERS.contains(&y.name.as_str())).then_some(()).and_then(|()| Some((format!("_sub_{:08x}", place(&y.name)?), None)))
    })
}

/// A new name, and what those that use it use instead.
type Renamed = (String, Option<String>);

/// `b` with its symbols named by `name`: None leaves one as it is, else its new name, and what those
/// that use it use instead when that's from elsewhere.
fn renamed(b: &[u8], o: &Whole<'_>, name: &mut dyn FnMut(&crate::join::Symbol) -> Option<Renamed>) -> Option<Vec<u8>> {
    let symptr = u32_at(b, 8)? as usize;
    let count = u32_at(b, 12)?;
    let strings = symptr + 18 * count as usize;
    let mut out = b.get(..strings)?.to_vec();
    let mut texts = b.get(strings..strings + (u32_at(b, strings).unwrap_or(4) as usize).max(4))?.to_vec();
    let mut add = |n: &str| {
        let at = texts.len() as u32;
        texts.extend(n.bytes());
        texts.push(0);
        at
    };
    let mut all: Vec<_> = o.symbols.iter().collect();
    all.sort_by_key(|s| s.0);
    let mut instead: BTreeMap<u32, u32> = BTreeMap::new();
    for (i, y) in all {
        let Some((new, other)) = name(y) else { continue };
        let at = symptr + 18 * *i as usize;
        out[at..at + 4].fill(0);
        out[at + 4..at + 8].copy_from_slice(&add(&new).to_le_bytes());
        if let Some(other) = other {
            instead.insert(*i, count + instead.len() as u32);
            out.extend([0; 4]);
            out.extend(add(&other).to_le_bytes());
            out.extend([0, 0, 0, 0, 0, 0, 0, 0, EXTERNAL, 0]);
        }
    }
    out[12..16].copy_from_slice(&(count + instead.len() as u32).to_le_bytes());
    for s in 0..usize::from(u16_at(b, 2)?) {
        let h = 20 + 40 * s;
        let rel = u32_at(b, h + 24)? as usize;
        for k in 0..usize::from(u16_at(b, h + 32)?) {
            let at = rel + 10 * k + 4;
            if let Some(new) = instead.get(&u32_at(b, at)?) {
                out[at..at + 4].copy_from_slice(&new.to_le_bytes());
            }
        }
    }
    let n = texts.len() as u32;
    texts[..4].copy_from_slice(&n.to_le_bytes());
    out.extend(texts);
    Some(out)
}

/// The functions that are called in a way only the original's compiler knows, and those that call
/// them: all of them have to be the drafts, or none.
pub fn bound(s: &Split) -> BTreeSet<u32> {
    let own_way = |a: &u32| s.shapes.protos.get(a).is_some_and(|p| p.chosen != 0);
    let calls = |f: &crate::program::Function| s.program.instructions(f).iter().any(|i| (i.is_call_near() || i.is_jmp_near()) && own_way(&i.near_branch32()));
    s.program.functions.iter().filter(|(e, f)| own_way(e) || calls(f)).map(|f| *f.0).collect()
}

/// The original's own code of a function as an object, to find which of the drafts is at fault: a
/// program with it isn't free of the original's.
pub fn theirs(s: &Split, entry: u32, tables: &[(u32, u32)]) -> Option<Vec<u8>> {
    let cleanup = |a: u32| s.program.exceptions.contains_key(&a);
    let p = &s.program;
    let f = p.functions.get(&entry)?;
    let code = p.instructions(f);
    let mut end = code.last()?.next_ip32();
    for t in tables {
        if t.0 >= end && t.0 < end + 16 {
            end = t.1;
        }
    }
    let mut w = Writer::default();
    let text = w.section(".text$at", CODE);
    let mut bytes = p.image.read(entry, (end - entry) as usize)?.to_vec();
    w.names.insert(name_of(entry), (text, 0));
    let mut put = |at: u32, to: u32, relative: bool| {
        let k = (at - entry) as usize;
        let inside = (entry..end).contains(&to);
        if relative && inside || k + 4 > bytes.len() {
            return;
        }
        bytes[k..k + 4].copy_from_slice(&if inside { to - entry } else { 0 }.to_le_bytes());
        w.sections[text].places.push((k as u32, name_of(if inside { entry } else { to }), if relative { REL32 } else { DIR32 }));
    };
    let last = code.last()?.next_ip32();
    for i in &code {
        let b = p.image.read(i.ip32(), i.len())?;
        let mut d = iced_x86::Decoder::with_ip(32, b, i.ip(), iced_x86::DecoderOptions::NONE);
        let i = d.decode();
        let o = d.get_constant_offsets(&i);
        if i.is_call_near() || i.is_jmp_near() || i.is_jcc_near() {
            put(i.next_ip32() - 4, i.near_branch32(), true);
            continue;
        }
        for (at, size) in [(o.displacement_offset(), o.displacement_size()), (o.immediate_offset(), o.immediate_size())] {
            let to = u32_at(b, at).unwrap_or(0);
            if size == 4 && p.image.mapped(to) && (!p.image.is_code(to) || (entry..end).contains(&to) || p.functions.contains_key(&to) || cleanup(to)) {
                put(i.ip32() + at as u32, to, false);
            }
        }
    }
    for at in (last.next_multiple_of(4)..end.saturating_sub(3)).step_by(4) {
        if let Some(to) = p.image.u32(at).filter(|t| (entry..end).contains(t)) {
            put(at, to, false);
        }
    }
    w.sections[text].bytes = bytes;
    Some(w.write())
}

/// Everything the linker needs for the program `s` was made from, but for the library.
pub fn kit(s: &Split, objects: &[(u32, Vec<u8>)], libraries: &Libraries) -> Kit {
    let mut out = Kit::default();
    let p = &s.program;
    let (library, asked): (BTreeMap<u32, String>, BTreeMap<u32, String>) =
        library_names(p, &libraries.known).into_iter().partition(|n| libraries.defined.contains(&n.1));
    let names = Names::of(s);
    // What the library has isn't the program's, though it was taken for it.
    let objects: Vec<&(u32, Vec<u8>)> = objects.iter().filter(|o| !library.contains_key(&o.0)).collect();
    let have: BTreeSet<u32> = objects.iter().map(|o| o.0).collect();
    let wanted: RefCell<BTreeSet<u32>> = RefCell::default();
    let mut imports: BTreeSet<u32> = BTreeSet::new();
    // The original's own functions, which come with what their exceptions run.
    let its = |o: &&&(u32, Vec<u8>)| Whole::read(&o.1).is_some_and(|w| w.symbols.values().any(|y| y.name == name_of(o.0)));
    let taken: BTreeSet<u32> = objects.iter().filter(its).map(|o| o.0).collect();
    let mut ends: Vec<(u32, u32)> = Vec::new();
    for c in s.cover().iter().filter(|c| !taken.is_empty() && c.what == crate::cover::What::Cleanup) {
        match ends.last_mut() {
            Some(l) if l.1 == c.from => l.1 = c.to,
            _ => ends.push((c.from, c.to)),
        }
    }
    // What the name of a place in the original is, for the linker.
    let called = |at: u32, imports: &mut BTreeSet<u32>| -> String {
        if let Some(n) = library.get(&at) {
            return n.clone();
        }
        if let Some(n) = libraries.imports.get(&at) {
            return n.clone();
        }
        if p.image.imports.contains_key(&at) {
            imports.insert(at);
            return format!("__imp_{}", name_of(at));
        }
        wanted.borrow_mut().insert(at);
        name_of(at)
    };
    for (k, (entry, bytes)) in objects.iter().enumerate() {
        let (Some(o), Some(read)) = (Whole::read(bytes), Object::read(bytes.clone())) else {
            out.left.insert(*entry, "not an object".into());
            continue;
        };
        if o.symbols.values().any(|y| y.name == name_of(*entry)) {
            // The original's own, which names places by where they are.
            let new = renamed(bytes, &o, &mut |y| {
                let at = u32::from_str_radix(y.name.strip_prefix("_at_")?, 16).ok().filter(|at| at != entry)?;
                Some((called(at, &mut imports), None))
            });
            out.objects.extend(new.map(|b| (*entry, b)));
            continue;
        }
        let Some(own_name) = read.functions().find(|n| address_in(n) == Some(*entry)).or_else(|| read.functions().next()).map(str::to_string) else {
            out.left.insert(*entry, "no function".into());
            continue;
        };
        let own: HashMap<String, u32> = s.names_used(*entry, &read);
        let tables = s.compiled(*entry, &read).map(|c| s.tables_in_order(*entry, &c)).unwrap_or_default();
        let by_register = s.shapes.protos.get(entry).is_some_and(|p| p.chosen != 0);
        let calls =
            o.symbols.values().find(|y| y.section > 0 && y.name != own_name && y.name.contains("craft_calls_")).map(|y| y.name.clone()).filter(|_| by_register);
        let public = calls.unwrap_or_else(|| own_name.clone());
        let new = renamed(bytes, &o, &mut |y| {
            if y.class != EXTERNAL {
                return None;
            }
            if y.name == public {
                return Some((name_of(*entry), None));
            }
            let table = y.name.starts_with("??_7") && y.name.contains("@@6B");
            if table && let Some(at) = s.table_like(*entry, &read.held(&y.name)).or_else(|| tables.get(&y.name).copied()) {
                return Some((format!("_own_{k}_{}", y.name), Some(called(at, &mut imports))));
            }
            if y.section > 0 {
                return Some((format!("_own_{k}_{}", y.name), None));
            }
            if IS_LINKERS.contains(&y.name.as_str()) {
                return None;
            }
            if let Some(at) = names.find(&y.name, &own) {
                return Some((called(at, &mut imports), None));
            }
            if library.values().any(|n| *n == y.name) {
                return None;
            }
            *out.nothing.entry(y.name.clone()).or_default() += 1;
            Some(("_nothing".into(), None))
        });
        match new {
            Some(b) => out.objects.push((*entry, b)),
            None => _ = out.left.insert(*entry, "not an object".into()),
        }
    }
    let used = wanted.borrow().clone();
    let mut w = Writer::default();
    let text = w.section(".text$at", CODE);
    w.names.insert("_nothing".into(), (text, 0));
    w.sections[text].bytes.extend([0xc3, 0xcc, 0xcc, 0xcc]);
    let jump = |w: &mut Writer, name: String, to: String| {
        let at = w.sections[text].bytes.len() as u32;
        w.sections[text].bytes.extend([0xe9, 0, 0, 0, 0, 0xcc, 0xcc, 0xcc]);
        w.sections[text].places.push((at + 1, to, REL32));
        w.names.insert(name, (text, at));
    };
    // The data, with each address in it as one, wherever the linker puts what's there.
    let functions = |a: u32| p.functions.contains_key(&a);
    let mut data: Vec<(usize, u32, u32)> = Vec::new();
    let kept = |x: &&crate::image::Section| !x.code && !x.name.starts_with(".rsrc") && !x.name.starts_with(".reloc");
    let mut parts: Vec<(u32, u32, u32)> = p.image.sections.iter().filter(kept).map(|x| (x.va, x.raw, x.size)).collect();
    // Some of it is among the code.
    for t in s.cover().iter().filter(|c| c.what == crate::cover::What::Table) {
        match parts.last_mut() {
            Some(l) if l.0 + l.1 == t.from => (l.1, l.2) = (t.to - l.0, t.to - l.0),
            _ => parts.push((t.from, t.to - t.from, t.to - t.from)),
        }
    }
    // A piece of a function that something else leads to starts where nothing goes on from above: a
    // short text can look like an address too.
    let piece = |f: &crate::program::Function, to: u32| {
        let all = p.instructions(f);
        let k = all.partition_point(|i| i.ip32() < to);
        all.get(k).is_some_and(|i| i.ip32() == to)
            && k.checked_sub(1).is_some_and(|k| !matches!(all[k].flow_control(), iced_x86::FlowControl::Next | iced_x86::FlowControl::ConditionalBranch))
    };
    let table = |a: u32| parts.iter().any(|t| (t.0..t.0 + t.1).contains(&a));
    for (va, raw, size) in &parts {
        let k = w.section(".data$at", DATA);
        let mut b = p.image.read(*va, *raw as usize).unwrap_or(&[]).to_vec();
        for i in (0..b.len().saturating_sub(3)).step_by(4) {
            let to = u32_at(&b, i).unwrap_or(0);
            let code = p.image.section(to).is_some_and(|s| s.code);
            // The end of a text can look like an address.
            let text = i > 3 && b[i - 4..i + 3].iter().all(|c| (b' '..0x7f).contains(c));
            if ends.iter().any(|e| (e.0..e.1).contains(&to)) {
                w.sections[k].places.push((i as u32, called(to, &mut imports), DIR32));
                b[i..i + 4].fill(0);
                continue;
            }
            let within =
                p.functions.range(..=to).next_back().filter(|f| code && !text && taken.contains(f.0) && *f.0 != to && f.1.contains(to) && piece(f.1, to));
            if let Some((e, _)) = within {
                w.sections[k].places.push((i as u32, name_of(*e), DIR32));
                b[i..i + 4].copy_from_slice(&(to - e).to_le_bytes());
                continue;
            }
            if text
                || !p.image.mapped(to)
                || p.image.imports.contains_key(&(va + i as u32))
                || code && !functions(to) && !library.contains_key(&to) && !table(to)
            {
                continue;
            }
            let n = called(to, &mut imports);
            w.sections[k].places.push((i as u32, n, DIR32));
            b[i..i + 4].fill(0);
        }
        w.sections[k].bytes = b;
        data.push((k, *va, va + raw));
        if size > raw {
            let k = w.section(".bss$at", ZEROES);
            w.sections[k].size = size - raw;
            data.push((k, va + raw, va + size));
        }
    }
    // What runs before the program itself: the library has where the list starts and ends.
    let place = |n: &str| library.iter().find(|l| l.1 == n).map(|l| *l.0);
    for (first, last, name) in [("___xc_a", "___xc_z", ".CRT$XCU"), ("___xi_a", "___xi_z", ".CRT$XIU")] {
        let (Some(a), Some(z)) = (place(first), place(last)) else { continue };
        let k = w.section(name, DATA);
        for at in (a..z).step_by(4) {
            if let Some(f) = p.image.u32(at).filter(|f| have.contains(f)) {
                let off = w.sections[k].bytes.len() as u32;
                w.sections[k].bytes.extend([0; 4]);
                w.sections[k].places.push((off, name_of(f), DIR32));
            }
        }
    }
    for (from, to) in &ends {
        let start = w.sections[text].bytes.len() as u32;
        let mut b = p.image.read(*from, (to - from) as usize).unwrap_or(&[]).to_vec();
        let all: Vec<_> = iced_x86::Decoder::with_ip(32, &b.clone(), u64::from(*from), iced_x86::DecoderOptions::NONE).into_iter().collect();
        for i in &all {
            w.names.entry(name_of(i.ip32())).or_insert((text, start + i.ip32() - from));
            let (at, k) = (start + i.next_ip32() - 4 - from, (i.next_ip32() - 4 - from) as usize);
            if (i.is_call_near() || i.is_jmp_near()) && !(*from..*to).contains(&i.near_branch32()) {
                let n = called(i.near_branch32(), &mut imports);
                w.sections[text].places.push((at, n, REL32));
                b[k..k + 4].fill(0);
            } else if i.op_count() == 2 && i.op1_kind() == iced_x86::OpKind::Immediate32 && p.image.mapped(i.immediate32()) {
                let n = called(i.immediate32(), &mut imports);
                w.sections[text].places.push((at, n, DIR32));
                b[k..k + 4].fill(0);
            }
        }
        w.sections[text].bytes.extend(b);
    }
    // Jumps to what's imported.
    let stubs: Vec<u32> = wanted.borrow().iter().copied().filter(|a| crate::cover::stubs(p).contains(a)).collect();
    for at in stubs {
        if let Some(to) = p.image.read(at, 2).filter(|b| *b == [0xff, 0x25]).and_then(|_| p.image.u32(at + 2)) {
            let here = w.sections[text].bytes.len() as u32;
            let n = called(to, &mut imports);
            w.sections[text].bytes.extend([0xff, 0x25, 0, 0, 0, 0, 0xcc, 0xcc]);
            w.sections[text].places.push((here + 2, n, DIR32));
            w.names.insert(name_of(at), (text, here));
        }
    }
    // What the library calls that is the program's own.
    for (at, n) in asked.iter().filter(|l| have.contains(l.0)) {
        jump(&mut w, n.clone(), name_of(*at));
    }
    // What's imported, by the file it's from.
    let mut from: BTreeMap<&str, Vec<u32>> = BTreeMap::new();
    for at in &imports {
        from.entry(p.image.imports[at].library.as_str()).or_default().push(*at);
    }
    let (dirs, looks, slots, texts) = (w.section(".idata$2", WORDS), w.section(".idata$4", WORDS), w.section(".idata$5", WORDS), w.section(".idata$6", WORDS));
    let here = |w: &Writer, k: usize| w.sections[k].bytes.len() as u32;
    for (n, (file, list)) in from.iter().enumerate() {
        let (l, t, f, d) = (format!("_looks_{n}"), format!("_slots_{n}"), format!("_file_{n}"), here(&w, dirs));
        w.names.insert(l.clone(), (looks, here(&w, looks)));
        w.names.insert(t.clone(), (slots, here(&w, slots)));
        w.names.insert(f.clone(), (texts, here(&w, texts)));
        w.sections[texts].bytes.extend(file.bytes().chain([0]));
        w.sections[dirs].bytes.extend([0; 20]);
        w.sections[dirs].places.extend([(d, l, DIR32NB), (d + 12, f, DIR32NB), (d + 16, t, DIR32NB)]);
        for at in list {
            let i = &p.image.imports[at];
            let slot = here(&w, slots);
            w.names.insert(format!("__imp_{}", name_of(*at)), (slots, slot));
            for k in [looks, slots] {
                let off = here(&w, k);
                if let Some(o) = i.name.strip_prefix('#').and_then(|o| o.parse::<u16>().ok()) {
                    w.sections[k].bytes.extend((0x8000_0000 | u32::from(o)).to_le_bytes());
                } else {
                    w.sections[k].bytes.extend([0; 4]);
                    w.sections[k].places.push((off, format!("_name_{at:08x}"), DIR32NB));
                }
            }
            while here(&w, texts) % 2 != 0 {
                w.sections[texts].bytes.push(0);
            }
            w.names.insert(format!("_name_{at:08x}"), (texts, here(&w, texts)));
            w.sections[texts].bytes.extend([0, 0]);
            w.sections[texts].bytes.extend(i.name.bytes().chain([0]));
        }
        for k in [looks, slots] {
            w.sections[k].bytes.extend([0; 4]);
        }
    }
    let mut wanted = wanted.into_inner();
    wanted.extend(data.iter().map(|d| d.1));
    out.names =
        library.iter().chain(&libraries.imports).map(|(at, n)| (n.clone(), *at)).chain(wanted.iter().chain(&have).map(|at| (name_of(*at), *at))).collect();
    for at in wanted.iter().filter(|a| !have.contains(a) || !out.objects.iter().any(|o| o.0 == **a)) {
        if let Some((k, a, _)) = data.iter().find(|d| (d.1..d.2).contains(at) || d.2 == *at && !p.image.is_code(*at)) {
            w.names.insert(name_of(*at), (*k, at - a));
        } else {
            if w.names.contains_key(&name_of(*at)) {
                continue;
            }
            if used.contains(at) {
                out.unnamed.insert(*at);
            }
            w.names.insert(name_of(*at), (text, 0));
        }
    }
    out.rest = w.write();
    out
}

/// The toolchain's libraries that a split says the program was linked with.
#[derive(Debug, Default, Clone)]
pub struct Libraries {
    pub files: BTreeSet<std::path::PathBuf>,
    /// Every name they give something.
    pub defined: BTreeSet<String>,
    /// The program's functions that are theirs.
    pub known: Vec<Known>,
    /// What the linker calls what's imported from a file the toolchain has a library for.
    pub imports: BTreeMap<u32, String>,
    objects: Vec<Vec<u8>>,
}

impl Libraries {
    pub fn of(folder: &std::path::Path) -> Self {
        let text = std::fs::read(folder.join("library.json")).unwrap_or_default();
        let v: serde_json::Value = serde_json::from_slice(&text).unwrap_or_default();
        let mut files: BTreeMap<std::path::PathBuf, HashMap<String, Vec<u8>>> = BTreeMap::new();
        let mut out = Self::default();
        for f in v["functions"].as_array().into_iter().flatten() {
            let (Some(at), Some(name), Some(member), Some(file)) =
                (f["entry"].as_u64(), f["library_name"].as_str(), f["member"].as_str(), f["archive"].as_str())
            else {
                continue;
            };
            if crate::split::of_any_file(name) {
                continue;
            }
            let all = files.entry(file.into()).or_insert_with(|| {
                let b = std::fs::read(file).unwrap_or_default();
                members(&b).into_iter().filter(|m| is_object(m.1)).map(|(n, b)| (n, b.to_vec())).collect()
            });
            if let (Some(o), Ok(at)) = (all.get(member), u32::try_from(at)) {
                out.known.push(Known { at, name: name.to_string(), object: o.clone() });
            }
        }
        out.files = files.keys().cloned().collect();
        out.objects = files.into_values().flat_map(HashMap::into_values).collect();
        for o in &out.objects {
            let all = Whole::read(o).map(|w| w.symbols).unwrap_or_default();
            // What has no place and a size is given one by the linker.
            out.defined.extend(
                all.into_values().filter(|y| y.class == EXTERNAL && (y.section > 0 || y.section == 0 && y.value > 0 || y.section == -1)).map(|y| y.name),
            );
        }
        out
    }

    /// Take what the program imports from the toolchain's own libraries for that, in `folders`.
    pub fn import(&mut self, image: &Image, folders: &[std::path::PathBuf]) {
        let mut texts: BTreeMap<String, Option<(std::path::PathBuf, Vec<u8>)>> = BTreeMap::new();
        for (at, i) in &image.imports {
            let stem = i.library.rsplit_once('.').map_or(i.library.as_str(), |s| s.0).to_ascii_lowercase();
            let file = texts.entry(stem.clone()).or_insert_with(|| {
                let path = folders.iter().map(|f| f.join(format!("{stem}.lib"))).find(|p| p.is_file())?;
                let b = std::fs::read(&path).ok()?;
                Some((path, b))
            });
            let Some((path, b)) = file else { continue };
            let start = format!("__imp__{}", i.name);
            let same = |k: usize| {
                let rest = &b[k + start.len()..];
                let end = rest.iter().position(|c| *c == 0)?;
                let more = std::str::from_utf8(&rest[..end]).ok()?;
                (more.is_empty() || more.strip_prefix('@').is_some_and(|n| n.bytes().all(|c| c.is_ascii_digit()))).then(|| format!("{start}{more}"))
            };
            let found = b.windows(start.len()).enumerate().filter(|w| w.1 == start.as_bytes()).find_map(|w| same(w.0));
            if let Some(n) = found {
                self.files.insert(path.clone());
                self.imports.insert(*at, n);
            }
        }
    }

    /// Leave out what was taken for the libraries' by a few bytes, where what it calls isn't what
    /// theirs calls: one that only hands something on is alike in every program.
    pub fn doubt(&mut self, image: &Image) -> BTreeSet<u32> {
        let names: HashMap<u32, String> = self.known.iter().map(|k| (k.at, k.name.clone())).collect();
        let mut whose: HashMap<String, Vec<usize>> = HashMap::new();
        for (k, b) in self.objects.iter().enumerate() {
            for y in Whole::read(b).map(|o| o.symbols).unwrap_or_default().into_values().filter(|y| y.class == EXTERNAL && y.section > 0) {
                whose.entry(y.name).or_default().push(k);
            }
        }
        let is = |name: &str, at: u32| {
            names.get(&at).is_some_and(|n| n == name)
                || whose.get(name).into_iter().flatten().any(|k| {
                    let Some(o) = Whole::read(&self.objects[*k]) else { return false };
                    o.symbols.values().find(|y| y.name == name && y.section > 0).is_some_and(|y| fits(image, &o, y, at, 0).is_some())
                })
        };
        let odd = |k: &Known| -> Option<bool> {
            let o = Whole::read(&k.object)?;
            let y = o.symbols.values().find(|y| y.name == k.name && y.section > 0)?;
            if fits(image, &o, y, k.at, 0).is_some_and(|n| n >= SURE) {
                return Some(false);
            }
            let part = o.parts.get(&y.section)?;
            let end =
                o.symbols.values().filter(|z| z.section == y.section && z.value > y.value && z.class == EXTERNAL).map(|z| z.value).min().unwrap_or(part.size);
            Some(part.places.iter().filter(|r| r.2 == REL32 && (y.value..end).contains(&r.0)).any(|(off, sym, _)| {
                let at = k.at + off - y.value;
                let to = image.u32(at).map(|w| w.wrapping_add(at + 4).wrapping_sub(u32_at(part.bytes, *off as usize).unwrap_or(0)));
                o.symbols.get(sym).is_some_and(|z| whose.contains_key(&z.name) && to.is_some_and(|to| !is(&z.name, to)))
            }))
        };
        let out: BTreeSet<u32> = self.known.iter().filter(|k| odd(k) == Some(true)).map(|k| k.at).collect();
        self.known.retain(|k| !out.contains(&k.at));
        out
    }

    /// Some of a library's functions have the same code, and only what comes after them in their
    /// object, or the data they use, says which is which. Gives the names that were another's.
    pub fn settle(&mut self, image: &Image) -> BTreeMap<u32, String> {
        let read: Vec<Whole<'_>> = self.objects.iter().filter_map(|b| Whole::read(b)).collect();
        // Each function by its first byte, with its first bytes: those the linker fills in are none.
        let mut by: HashMap<u8, Vec<Start<'_>>> = HashMap::new();
        for (k, o) in read.iter().enumerate() {
            for y in o.symbols.values().filter(|y| y.class == EXTERNAL && y.section > 0) {
                let Some(x) = o.parts.get(&y.section).filter(|x| x.code) else { continue };
                let last = o.symbols.values().filter(|z| z.section == y.section && z.value > y.value && z.class == EXTERNAL).map(|z| z.value).min();
                let end = last.unwrap_or(x.size).min(y.value + SURE as u32) as usize;
                let mut start: Vec<Option<u8>> = x.bytes.get(y.value as usize..end).unwrap_or(&[]).iter().copied().map(Some).collect();
                for (off, ..) in x.places.iter().filter(|p| p.0 >= y.value) {
                    start.iter_mut().skip((off - y.value) as usize).take(4).for_each(|b| *b = None);
                }
                if let Some(Some(b)) = start.first().copied() {
                    by.entry(b).or_default().push((k, y, start));
                }
            }
        }
        let mut better = Vec::new();
        for (i, k) in self.known.iter().enumerate() {
            let Some(first) = image.read(k.at, 1).map(|b| b[0]) else { continue };
            let is = |c: &&Start<'_>| image.read(k.at, c.2.len()).is_some_and(|b| b.iter().zip(&c.2).all(|(b, c)| c.is_none_or(|c| c == *b)));
            let mut best = Whole::read(&k.object)
                .and_then(|o| o.symbols.values().find(|y| y.name == k.name && y.section > 0).and_then(|y| fits(image, &o, y, k.at, 3)))
                .unwrap_or(SURE - CHANCE);
            let mut found = None;
            for (j, y, _) in by.get(&first).into_iter().flatten().filter(is).filter(|c| c.1.name != k.name) {
                if let Some(n) = fits(image, &read[*j], y, k.at, 3).filter(|n| *n >= best + CHANCE) {
                    best = n;
                    found = Some((*j, y.name.clone()));
                }
            }
            better.extend(found.map(|(j, name)| (i, j, name)));
        }
        let whose: Vec<(usize, Vec<u8>, String)> = {
            let kept: Vec<&Vec<u8>> = self.objects.iter().filter(|b| Whole::read(b).is_some()).collect();
            better.into_iter().filter_map(|(i, j, name)| Some((i, (*kept.get(j)?).clone(), name))).collect()
        };
        let mut out = BTreeMap::new();
        for (i, object, name) in whose {
            let k = &mut self.known[i];
            out.insert(k.at, name.clone());
            (k.name, k.object) = (name, object);
        }
        out
    }

    /// Which of the libraries' functions are at places the program uses that nothing says what they
    /// are, by their code, of which at least `least` bytes are the same.
    pub fn look(&mut self, p: &Program, places: &BTreeSet<u32>, least: usize) -> usize {
        let mut by: HashMap<u8, Vec<u32>> = HashMap::new();
        for at in places {
            by.entry(p.image.read(*at, 1).map_or(0, |b| b[0])).or_default().push(*at);
        }
        let mut found: BTreeMap<u32, (usize, Known)> = BTreeMap::new();
        for b in &self.objects {
            let Some(o) = Whole::read(b) else { continue };
            for y in o.symbols.values().filter(|y| y.class == EXTERNAL && y.section > 0) {
                let first = o.parts.get(&y.section).filter(|x| x.code).and_then(|x| x.bytes.get(y.value as usize));
                for at in first.and_then(|f| by.get(f)).into_iter().flatten() {
                    let n = fits(&p.image, &o, y, *at, 3).unwrap_or(0);
                    if n >= least && found.get(at).is_none_or(|k| k.0 < n) {
                        found.insert(*at, (n, Known { at: *at, name: y.name.clone(), object: b.clone() }));
                    }
                }
            }
        }
        let n = found.len();
        self.known.extend(found.into_values().map(|k| k.1));
        n
    }
}

/// A library's function: which object it's in, and its first bytes, as far as they're known.
type Start<'a> = (usize, &'a crate::join::Symbol, Vec<Option<u8>>);

/// As many bytes the same as this are no chance.
pub const SURE: usize = 24;
/// As few more as this may be.
const CHANCE: usize = 8;

/// How many bytes of a library's function are the same as what's at `at`, with those of what it
/// calls in its own object; None when some aren't.
fn fits(image: &Image, o: &Whole<'_>, y: &crate::join::Symbol, at: u32, deep: u32) -> Option<usize> {
    let part = o.parts.get(&y.section)?;
    let end = o.symbols.values().filter(|z| z.section == y.section && z.value > y.value && z.class == EXTERNAL).map(|z| z.value).min().unwrap_or(part.size);
    let code = part.bytes.get(y.value as usize..end as usize)?;
    let theirs = image.read(at, code.len())?;
    let mut open = vec![false; code.len()];
    let refs: Vec<&(u32, u32, u16)> = part.places.iter().filter(|r| (y.value..end).contains(&r.0)).collect();
    for r in &refs {
        open.iter_mut().skip((r.0 - y.value) as usize).take(4).for_each(|o| *o = true);
    }
    if !theirs.iter().zip(code).zip(&open).all(|((a, b), o)| *o || a == b) {
        return None;
    }
    let mut n = open.iter().filter(|o| !**o).count();
    // What comes next in the object says which it is of those that start alike.
    let next = o.symbols.values().find(|z| z.section == y.section && z.value == end && z.class == EXTERNAL).filter(|_| deep > 0);
    n += next.and_then(|z| fits(image, o, z, at + end - y.value, deep - 1)).unwrap_or(0);
    // So does data it uses that's the same.
    for (off, sym, _) in refs.iter().filter(|r| deep > 0 && r.2 == DIR32) {
        let Some(z) = o.symbols.get(sym).filter(|z| z.section > 0) else { continue };
        let Some(x) = o.parts.get(&z.section).filter(|x| !x.code) else { continue };
        let k = (off - y.value) as usize;
        let to = u32_at(theirs, k)?.wrapping_sub(u32_at(code, k)?);
        let end = o.symbols.values().filter(|w| w.section == z.section && w.value > z.value).map(|w| w.value).min().unwrap_or(x.size);
        let end = x.places.iter().map(|p| p.0).filter(|p| *p >= z.value).min().map_or(end, |p| p.min(end));
        if let Some(b) = x.bytes.get(z.value as usize..end as usize).filter(|b| image.read(to, b.len()).is_some_and(|a| a == *b)) {
            n += b.len();
        }
    }
    for (off, sym, kind) in refs.into_iter().filter(|r| deep > 0 && r.2 == REL32) {
        let Some(z) = o.symbols.get(sym).filter(|z| z.section > 0 && (z.section, z.value) != (y.section, y.value)) else { continue };
        let k = (off - y.value) as usize;
        let to = u32_at(theirs, k)?.wrapping_add(at + k as u32 + 4).wrapping_sub(u32_at(code, k)?);
        if *kind == REL32 && o.parts.get(&z.section).is_some_and(|x| x.code) {
            n += fits(image, o, z, to, deep - 1)?;
        }
    }
    Some(n)
}

/// The files in a library, by name.
pub fn members(b: &[u8]) -> Vec<(String, &[u8])> {
    let mut out = Vec::new();
    let (mut at, mut long): (usize, &[u8]) = (8, &[]);
    if b.get(..8) != Some(b"!<arch>\n") {
        return out;
    }
    while let Some(h) = b.get(at..at + 60) {
        let field = |r: std::ops::Range<usize>| String::from_utf8_lossy(&h[r]).trim().to_string();
        let Ok(size) = field(48..58).parse::<usize>() else { break };
        let Some(body) = b.get(at + 60..at + 60 + size) else { break };
        let name = field(0..16);
        if name == "//" {
            long = body;
        } else if let Some(o) = name.strip_prefix('/').and_then(|n| n.parse::<usize>().ok()) {
            let end = |c: &u8| *c == 0 || *c == b'\n';
            let n: Vec<u8> = long.get(o..).unwrap_or(&[]).iter().take_while(|c| !end(c)).copied().collect();
            out.push((String::from_utf8_lossy(&n).trim_end_matches('/').to_string(), body));
        } else if name != "/" {
            out.push((name.trim_end_matches('/').to_string(), body));
        }
        at += 60 + size + size % 2;
    }
    out
}

/// How many sections an object has; a reader of only that much says whether it is one.
pub fn is_object(b: &[u8]) -> bool {
    u16_at(b, 0) == Some(0x14c) && u16_at(b, 2).is_some_and(|n| n > 0)
}

//! What a split's disassembly says about names and types, each with what it came from, and C
//! source skeletons in which every function starts as its assembly.
//!
//! Only what the program itself shows is used: its symbols, exports and imports, tables that pair
//! a name with a function, the registers and memory a function uses, and the strings it refers to.
//! A function nothing names keeps its generated name; a grouping nothing supports says so.

use crate::reasm::{PieceKind, Split};
use craft_anything_disasm::dataflow;
use craft_anything_disasm::decode::{Flow, Op};
use craft_anything_disasm::{Image, Mode, Program};
use craft_anything_formats::SymbolKind;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

/// Most def-use nodes and edges read per function for its prototype and structures.
const MAX_NODES: usize = 4000;
/// Shortest run of (name, function) pairs taken as a registration table.
const MIN_TABLE: usize = 3;
/// Most entries read from one registration table.
const MAX_TABLE: usize = 4096;
/// Most functions in a skeleton file whose unit nothing names.
const MAX_UNNAMED_UNIT: usize = 200;

/// A name for an address, and what says so.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Named {
    #[serde(serialize_with = "hex")]
    pub addr: u64,
    pub name: String,
    pub source: String,
}

/// A function's prototype as its code uses it.
#[derive(Debug, Clone, Serialize)]
pub struct Prototype {
    #[serde(serialize_with = "hex")]
    pub entry: u64,
    /// The argument registers it reads before writing.
    pub params: Vec<String>,
    /// How many bytes of arguments it pops (`ret n`): a callee-cleans convention.
    pub pops: Option<u16>,
    /// It returns (a function that never does has no result).
    pub returns: bool,
    pub source: String,
}

/// A structure from the field offsets one pointer is used at.
#[derive(Debug, Clone, Serialize)]
pub struct Structure {
    pub name: String,
    /// (offset, width in bytes; 0 when the access doesn't say).
    pub fields: Vec<(u64, u8)>,
    /// The function and argument register the pointer arrives in.
    #[serde(serialize_with = "hex")]
    pub function: u64,
    pub param: String,
    pub source: String,
}

/// A translation unit: functions grouped together, and why.
#[derive(Debug, Clone, Serialize)]
pub struct Unit {
    pub name: String,
    #[serde(serialize_with = "hex_vec")]
    pub functions: Vec<u64>,
    pub source: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Context {
    /// Function names with evidence (generated names aren't listed).
    pub functions: Vec<Named>,
    /// Names for data, with evidence.
    pub globals: Vec<Named>,
    pub prototypes: Vec<Prototype>,
    pub structures: Vec<Structure>,
    pub units: Vec<Unit>,
    /// What the context couldn't do.
    pub notes: Vec<String>,
}

fn hex<S: serde::Serializer>(v: &u64, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&format!("{v:#x}"))
}

fn hex_vec<S: serde::Serializer>(v: &[u64], s: S) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeSeq;
    let mut q = s.serialize_seq(Some(v.len()))?;
    for a in v {
        q.serialize_element(&format!("{a:#x}"))?;
    }
    q.end()
}

/// C's keywords and the names the skeleton header defines: a function can't be called these.
const RESERVED: [&str; 47] = [
    "auto",
    "break",
    "case",
    "char",
    "const",
    "continue",
    "default",
    "do",
    "double",
    "else",
    "enum",
    "extern",
    "float",
    "for",
    "goto",
    "if",
    "inline",
    "int",
    "long",
    "register",
    "restrict",
    "return",
    "short",
    "signed",
    "sizeof",
    "static",
    "struct",
    "switch",
    "typedef",
    "union",
    "unsigned",
    "void",
    "volatile",
    "while",
    "asm",
    "bool",
    "true",
    "false",
    "alignas",
    "alignof",
    "nullptr",
    "typeof",
    "reg_t",
    "INCLUDE_ASM",
    "CONTEXT_H",
    "_Static_assert",
    "_Bool",
];

/// A name a C compiler and an assembler both take, or `None`.
pub fn c_name(s: &str) -> Option<String> {
    let s = s.trim();
    let ok = !s.is_empty()
        && s.len() <= 64
        && s.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !RESERVED.contains(&s)
        && !s.starts_with("__");
    ok.then(|| s.to_string())
}

/// A name made up from an address (`sub_401000`): it says nothing, whatever recorded it.
fn generated(name: &str) -> bool {
    ["sub_", "func_", "fn_", "loc_", "FUN_", "thunk_"]
        .iter()
        .any(|p| name.strip_prefix(p).is_some_and(|h| !h.is_empty() && h.chars().all(|c| c.is_ascii_hexdigit())))
}

/// The context of `split`, from the analyses it was made from (the first one says where code
/// and data are).
pub fn context(analyses: &[(&Image, &Program)], split: &Split) -> Context {
    let mut cx = Context::default();
    let Some(&(img, prog)) = analyses.first() else { return cx };
    let entries: BTreeSet<u64> = split.functions.iter().map(|f| f.entry).collect();
    let mut named: BTreeMap<u64, Named> = BTreeMap::new();
    let put = |named: &mut BTreeMap<u64, Named>, addr: u64, name: &str, source: String| {
        if let Some(name) = c_name(name).filter(|n| !generated(n)) {
            named.entry(addr).or_insert(Named { addr, name, source });
        }
    };
    // What the program's own tables name.
    for (i, p) in analyses {
        for f in p.functions.values().filter(|f| entries.contains(&f.entry)) {
            let source = match f.name_source {
                "symbol" => "the program's symbol table",
                "export" => "the program's exports",
                "import_thunk" => "a jump to the import it is named after",
                "objc" | "go_pclntab" => "the runtime's metadata",
                _ => continue,
            };
            put(&mut named, f.entry, &f.name, source.into());
        }
        for e in &i.bin.exports {
            if entries.contains(&e.addr) {
                put(&mut named, e.addr, &e.name, "the program's exports".into());
            }
        }
    }
    for s in &img.bin.symbols {
        if s.defined
            && s.addr != 0
            && s.kind == SymbolKind::Data
            && !img.is_exec(s.addr)
            && let Some(name) = c_name(&s.name)
        {
            cx.globals.push(Named { addr: s.addr, name, source: if s.dynamic { "the dynamic symbol table".into() } else { "the symbol table".into() } });
        }
    }
    // main: the first argument the entry point passes to the C library's start.
    if let Some((addr, why)) = main_from_start(img, prog)
        && entries.contains(&addr)
    {
        put(&mut named, addr, "main", why);
    }
    // Tables pairing a name with a function: (name, function) or (function, name) records.
    for (addr, name, why) in registration_tables(img, prog, split, &entries) {
        put(&mut named, addr, &name, why);
    }
    cx.functions = named.into_values().collect();
    for (i, p) in analyses {
        prototypes_and_structures(i, p, &entries, &mut cx);
    }
    cx.units = units(prog, split);
    if cx.prototypes.iter().all(|p| p.params.is_empty()) && matches!(prog.mode, Mode::X32) {
        cx.notes.push("32-bit x86 passes arguments on the stack: prototypes say only what a function pops, not what it reads".into());
    }
    cx
}

/// `lea rdi, [main]` before the entry point calls `__libc_start_main`.
fn main_from_start(img: &Image, prog: &Program) -> Option<(u64, String)> {
    let entry = img.bin.entry?;
    let f = prog.functions.get(&entry)?;
    let calls_start = f.calls.iter().any(|c| c.import.as_deref().is_some_and(|n| n.trim_start_matches('_').starts_with("libc_start_main")));
    if !calls_start || prog.mode != Mode::X64 {
        return None;
    }
    let mut a = entry;
    let mut main = None;
    while a < f.end {
        let i = img.decode(a, false)?;
        if i.writes.iter().any(|w| w == "rdi")
            && let Some(&t) = i.refs.first()
        {
            main = Some(t);
        }
        if matches!(i.flow, Flow::Call { .. } | Flow::IndirectCall { .. }) {
            break;
        }
        a = i.end();
    }
    main.map(|m| (m, format!("the address the entry point at {entry:#x} passes to __libc_start_main as main")))
}

/// Records in data that pair a string naming something with a function that has that name.
fn registration_tables(img: &Image, prog: &Program, split: &Split, entries: &BTreeSet<u64>) -> Vec<(u64, String, String)> {
    let ptr = img.pointer_size();
    let big = prog.mode.big_endian();
    let word = |a: u64| -> Option<u64> {
        let b = img.read(a, ptr as usize)?;
        Some(match (ptr, big) {
            (8, false) => u64::from_le_bytes(b.try_into().ok()?),
            (8, true) => u64::from_be_bytes(b.try_into().ok()?),
            (_, false) => u64::from(u32::from_le_bytes(b.try_into().ok()?)),
            (_, true) => u64::from(u32::from_be_bytes(b.try_into().ok()?)),
        })
    };
    // A C identifier ending in a NUL where the pointer points.
    let name_at = |a: u64| -> Option<String> {
        let p = word(a)?;
        let mut b = Vec::new();
        for k in 0..65 {
            let c = *img.read(p + k, 1)?.first()?;
            if c == 0 {
                break;
            }
            b.push(c);
        }
        c_name(std::str::from_utf8(&b).ok()?)
    };
    let func_at = |a: u64| word(a).filter(|p| entries.contains(p) || entries.contains(&(p & !1)));
    let mut out = Vec::new();
    for p in split.pieces.iter().filter(|p| matches!(p.kind, PieceKind::Copied)) {
        if img.read(p.vma, 1).is_none() {
            continue;
        }
        let mut a = p.vma.div_ceil(ptr) * ptr;
        let end = p.vma + p.len;
        while a + 2 * ptr <= end {
            // Either order: name first or function first.
            let order = [(0, ptr), (ptr, 0)].into_iter().find(|&(n, f)| {
                (0..MIN_TABLE as u64).all(|k| {
                    let r = a + k * 2 * ptr;
                    r + 2 * ptr <= end && name_at(r + n).is_some() && func_at(r + f).is_some()
                })
            });
            let Some((n, f)) = order else {
                a += ptr;
                continue;
            };
            let mut k = 0u64;
            while (k as usize) < MAX_TABLE {
                let r = a + k * 2 * ptr;
                let (Some(name), Some(func)) = (name_at(r + n), func_at(r + f)) else { break };
                if r + 2 * ptr > end {
                    break;
                }
                let why = format!("the table at {a:#x} pairs the string {name:?} with it (entry {k})");
                out.push((func & !1, name, why));
                k += 1;
            }
            a += k.max(1) * 2 * ptr;
        }
    }
    out
}

/// Each function's argument registers, and the structures its pointer arguments point at.
/// A function's argument registers in order, those it uses itself, those it passes on to a call
/// (callee, register), and whether only part of it was read.
type Uses = (Vec<String>, BTreeSet<String>, Vec<(u64, String)>, bool);

fn prototypes_and_structures(img: &Image, prog: &Program, entries: &BTreeSet<u64>, cx: &mut Context) {
    let have: BTreeSet<u64> = cx.prototypes.iter().map(|p| p.entry).collect();
    // Per function: the argument registers in the convention's order, the ones it uses itself,
    // and the ones it only passes on to a call (callee, register).
    let mut uses: BTreeMap<u64, Uses> = BTreeMap::new();
    for f in prog.functions.values().filter(|f| entries.contains(&f.entry) && !have.contains(&f.entry)) {
        let du = dataflow::def_use(img, prog, f, MAX_NODES, MAX_NODES * 2);
        let param_ids: BTreeMap<usize, &str> =
            du.nodes.iter().filter(|n| n.kind == "parameter").filter_map(|n| Some((n.id, n.defines.first()?.as_str()))).collect();
        let order: Vec<String> = param_ids.values().map(|s| s.to_string()).collect();
        let mut own: BTreeSet<String> = BTreeSet::new();
        let mut passed: Vec<(u64, String)> = Vec::new();
        for e in &du.edges {
            let Some(&reg) = param_ids.get(&e.from) else { continue };
            let Some(addr) = du.nodes.get(e.to).and_then(|n| n.addr) else { continue };
            // A call reads every argument register: it uses only as many as its callee takes.
            match img.decode(addr, false).map(|i| i.flow) {
                Some(Flow::Call { target }) => passed.push((target, reg.to_string())),
                Some(Flow::IndirectCall { .. }) => {}
                _ => {
                    own.insert(reg.to_string());
                }
            }
        }
        uses.insert(f.entry, (order, own, passed, du.truncated));
    }
    // A callee's count is known only once its own is: settle over the call graph a few times.
    let mut count: BTreeMap<u64, usize> = BTreeMap::new();
    for _ in 0..8 {
        let mut changed = false;
        for (&entry, (order, own, passed, _)) in &uses {
            let used = |r: &String| {
                own.contains(r)
                    || passed.iter().any(|(t, pr)| pr == r && order.iter().position(|o| o == r).is_some_and(|k| k < count.get(t).copied().unwrap_or(0)))
            };
            let n = order.iter().rposition(used).map_or(0, |l| l + 1);
            if count.get(&entry) != Some(&n) {
                count.insert(entry, n);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    for f in prog.functions.values().filter(|f| uses.contains_key(&f.entry)) {
        let (order, _, passed, truncated) = &uses[&f.entry];
        let n = count.get(&f.entry).copied().unwrap_or(0);
        let du = dataflow::def_use(img, prog, f, MAX_NODES, MAX_NODES * 2);
        let param_ids: BTreeMap<usize, &str> =
            du.nodes.iter().filter(|n| n.kind == "parameter").filter_map(|n| Some((n.id, n.defines.first()?.as_str()))).collect();
        let pops = last_ret_pop(img, f);
        let through = if passed.is_empty() { "" } else { ", or passed on to a callee that takes it" };
        cx.prototypes.push(Prototype {
            entry: f.entry,
            params: order[..n.min(order.len())].to_vec(),
            pops,
            returns: f.returns,
            source: format!("argument registers read before written{through}{}", if *truncated { " (of the part of the function read)" } else { "" }),
        });
        // Fields: memory read or written through a parameter's incoming value.
        let mut fields: BTreeMap<&str, BTreeMap<u64, u8>> = BTreeMap::new();
        for e in &du.edges {
            let Some(&reg) = param_ids.get(&e.from) else { continue };
            let Some(addr) = du.nodes.get(e.to).and_then(|n| n.addr) else { continue };
            let Some(i) = img.decode(addr, false) else { continue };
            for op in &i.ops {
                if let Op::Mem(m) = op
                    && m.index.is_none()
                    && m.base.as_deref().is_some_and(|b| same_reg(b, reg))
                    && (0..0x10000).contains(&m.disp)
                {
                    let w = fields.entry(reg).or_default().entry(m.disp as u64).or_insert(m.size);
                    *w = (*w).max(m.size);
                }
            }
        }
        for (reg, fl) in fields {
            if fl.len() < 2 {
                continue;
            }
            cx.structures.push(Structure {
                name: format!("s_{:x}_{reg}", f.entry),
                fields: fl.into_iter().collect(),
                function: f.entry,
                param: reg.to_string(),
                source: format!("the offsets {reg} is read and written at in the function at {:#x}, from its incoming value", f.entry),
            });
        }
    }
}

/// Whether `a` and `b` name the same register (`edi` and `rdi`).
fn same_reg(a: &str, b: &str) -> bool {
    let full = |r: &str| -> String {
        match r {
            "edi" | "di" | "dil" => "rdi".into(),
            "esi" | "si" | "sil" => "rsi".into(),
            "edx" | "dx" | "dl" => "rdx".into(),
            "ecx" | "cx" | "cl" => "rcx".into(),
            "eax" | "ax" | "al" => "rax".into(),
            _ if r.starts_with('r') && (r.ends_with('d') || r.ends_with('w') || r.ends_with('b')) && r.len() <= 4 => r[..r.len() - 1].to_string(),
            _ => r.to_string(),
        }
    };
    full(a) == full(b)
}

/// The bytes a `ret n` at the end of `f` pops.
fn last_ret_pop(img: &Image, f: &craft_anything_disasm::Function) -> Option<u16> {
    let b = f.blocks.iter().find(|b| matches!(b.term, craft_anything_disasm::Term::Return))?;
    let mut a = b.start;
    while a < b.end {
        let i = img.decode(a, false)?;
        if i.flow == Flow::Return {
            return match i.ops.first() {
                Some(Op::Imm(n)) => u16::try_from(*n).ok(),
                _ => None,
            };
        }
        a = i.end();
    }
    None
}

/// Units: functions that refer to a source file's name are in that file's unit, functions
/// between two of one unit's join it (a linker keeps a unit's functions together), and the rest
/// are grouped by address, saying nothing names them.
fn units(prog: &Program, split: &Split) -> Vec<Unit> {
    let funcs: Vec<(u64, u64)> = split.functions.iter().map(|f| (f.entry, f.entry + (f.end - f.file_offset))).collect();
    let in_func = |a: u64| funcs.partition_point(|&(s, _)| s <= a).checked_sub(1).filter(|&k| a < funcs[k].1);
    let mut file_of: BTreeMap<usize, (String, u64)> = BTreeMap::new();
    for s in &prog.strings {
        // A header's name is in every file that uses its inline functions: it says nothing of where
        // a function is.
        let Some(name) = source_file(&s.text).filter(|n| !is_header(n)) else { continue };
        for x in prog.xrefs_to.get(&s.addr).into_iter().flatten() {
            if let Some(k) = in_func(x.from) {
                file_of.entry(k).or_insert_with(|| (name.clone(), s.addr));
            }
        }
    }
    let mut out: Vec<Unit> = Vec::new();
    let mut k = 0;
    while k < funcs.len() {
        if let Some((name, at)) = file_of.get(&k).cloned() {
            // This unit runs on through functions with no other name, to its last one.
            let last = file_of.range(k..).take_while(|(_, (n, _))| *n == name).last().map_or(k, |(&j, _)| j);
            let next_other = file_of.range(k + 1..).find(|(_, (n, _))| *n != name).map_or(funcs.len(), |(&j, _)| j);
            let end = last.min(next_other.saturating_sub(1)).max(k);
            out.push(Unit {
                name: name.clone(),
                functions: funcs[k..=end].iter().map(|&(e, _)| e).collect(),
                source: format!("functions refer to the string {name:?} (at {at:#x}); those between them in link order join them"),
            });
            k = end + 1;
        } else {
            let stop = file_of.range(k..).next().map_or(funcs.len(), |(&j, _)| j).min(k + MAX_UNNAMED_UNIT);
            out.push(Unit {
                name: format!("unit_{:x}", funcs[k].0),
                functions: funcs[k..stop].iter().map(|&(e, _)| e).collect(),
                source: "nothing names this unit: its functions are grouped by address".into(),
            });
            k = stop;
        }
    }
    out
}

fn is_header(n: &str) -> bool {
    let n = n.to_ascii_lowercase();
    [".h", ".hpp", ".hh", ".hxx", ".inl"].iter().any(|e| n.ends_with(e))
}

/// The file name in a string that names a source file (`__FILE__`, an assertion's text).
fn source_file(text: &str) -> Option<String> {
    let t = text.trim();
    let last = t.rsplit(['/', '\\']).next()?;
    let (stem, ext) = last.rsplit_once('.')?;
    let ok_ext = matches!(ext.to_ascii_lowercase().as_str(), "c" | "cc" | "cpp" | "cxx" | "h" | "hpp" | "s" | "asm");
    let ok_stem = !stem.is_empty() && stem.len() <= 64 && stem.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
    (ok_ext && ok_stem && !t.contains(' ')).then(|| last.to_string())
}

/// The skeleton: `include/context.h`; the skeleton build's own files in [`SKELETON_DIR`], one C
/// file per unit in link order, each function its assembly included by a macro (in address
/// order), and `data.c` for the rest of the files; and, for the person, one file in `src/` per
/// source file of the program's own, named as its author named it (`evergame.cpp`, `SArray.h`)
/// with every piece of it the split found, and `src/data.c`. The paths are relative to the
/// split's folder, where the compiler runs.
pub fn skeleton(cx: &Context, split: &Split, mode: Mode, extra: &[&str]) -> Vec<(String, String)> {
    let names: BTreeMap<u64, &Named> = cx.functions.iter().map(|n| (n.addr, n)).collect();
    let protos: BTreeMap<u64, &Prototype> = cx.prototypes.iter().map(|p| (p.entry, p)).collect();
    let by_entry: BTreeMap<u64, &crate::reasm::SplitFunction> = split.functions.iter().map(|f| (f.entry, f)).collect();
    let reg_t = if matches!(mode, Mode::X64 | Mode::A64) { "unsigned long long" } else { "unsigned int" };
    let mut h = String::from("/* What the disassembly says about names and types. Every guess says what it came from. */\n");
    let _ = writeln!(
        h,
        "#ifndef CONTEXT_H\n#define CONTEXT_H\ntypedef {reg_t} reg_t;\n/* A function still in assembly: its file, assembled where the C file is. A hybrid build (CRAFT_HYBRID) links it from its assembly instead, so there it is nothing. */\n#ifdef CRAFT_HYBRID\n#define INCLUDE_ASM(file)\n#else\n#define INCLUDE_ASM(file) __asm__(\".include \\\"\" file \"\\\"\")\n#endif\n"
    );
    let mut used: BTreeSet<String> = BTreeSet::new();
    let mut c_of: BTreeMap<u64, String> = BTreeMap::new();
    for f in &split.functions {
        let base = names.get(&f.entry).map_or_else(|| f.name.clone(), |n| n.name.clone());
        let base = c_name(&base).unwrap_or_else(|| format!("func_{:x}", f.entry));
        let name = if used.insert(base.clone()) { base } else { format!("{base}_{:x}", f.entry) };
        used.insert(name.clone());
        c_of.insert(f.entry, name);
    }
    for s in &cx.structures {
        let _ = writeln!(h, "/* {} */\nstruct {} {{", s.source, s.name);
        let mut at = 0u64;
        for &(off, w) in &s.fields {
            if off < at {
                continue;
            }
            if off > at {
                let _ = writeln!(h, "    unsigned char pad_{at:x}[{:#x}];", off - at);
            }
            let ty = match w {
                1 => "unsigned char",
                2 => "unsigned short",
                8 => "unsigned long long",
                _ => "unsigned int",
            };
            let _ = writeln!(h, "    {ty} f_{off:x};");
            at = off + u64::from(if w == 0 { 4 } else { w });
        }
        h.push_str("};\n");
    }
    for g in &cx.globals {
        let _ = writeln!(h, "/* {:#x}: {} */", g.addr, g.source);
    }
    // Every function's guessed declaration, for the skeleton build. A hybrid build leaves them out:
    // a function written in C declares its callees with their real types, which a guessed
    // `reg_t f(void)` would clash with (FDNY's Camera_Update declared `void sub_422060(void)`).
    h.push_str("/* Guessed declarations, for the skeleton build only: in C, declare a function you call with its real types. */\n#ifndef CRAFT_HYBRID\n");
    for (entry, name) in &c_of {
        let why = names.get(entry).map_or("no name found: generated from its address", |n| n.source.as_str());
        let p = protos.get(entry);
        let args = p.map_or("void".to_string(), |p| {
            if p.params.is_empty() { "void".into() } else { p.params.iter().map(|r| format!("reg_t {r}")).collect::<Vec<_>>().join(", ") }
        });
        let pops = p.and_then(|p| p.pops).map_or(String::new(), |n| format!("; pops {n} bytes of arguments"));
        let _ = writeln!(h, "/* {entry:#x}: {why}{pops} */\nreg_t {name}({args});");
    }
    h.push_str("#endif\n#endif\n");
    let mut files = vec![("include/context.h".to_string(), h)];
    // A program with C++ source files of its own: its files without a name are C++ too.
    let cpp = cx.units.iter().any(|u| is_cpp_file(&u.name));
    let mut placed: BTreeSet<u64> = BTreeSet::new();
    let mut stems: BTreeSet<String> = BTreeSet::new();
    let mut persons: Vec<(String, String)> = Vec::new();
    let mut person_at: BTreeMap<String, usize> = BTreeMap::new();
    for u in &cx.units {
        let mut body = String::new();
        for e in &u.functions {
            let Some(f) = by_entry.get(e) else { continue };
            if !placed.insert(*e) {
                continue;
            }
            let _ = writeln!(body, "/* {} */\nINCLUDE_ASM(\"{}\");\n", c_of.get(e).map_or("", String::as_str), f.file);
        }
        // The skeleton build compiles each unit on its own, in link order: a file the program
        // has in several places (a header's inline code) is a unit for each, under names of
        // their own, as one name written twice kept only the last.
        let base = safe_file(&u.name);
        let mut stem = base.clone();
        let mut n = 1;
        while !stems.insert(stem.to_ascii_lowercase()) {
            n += 1;
            stem = format!("{base}_{n}");
        }
        files.push((format!("{SKELETON_DIR}/{stem}.c"), format!("/* {}: {} */\n#include \"../../include/context.h\"\n\n{body}", u.name, u.source)));
        // The person's: one file per source file, every piece of it in one place.
        let file = format!("src/{}", unit_file(&u.name, cpp));
        match person_at.get(&file.to_ascii_lowercase()) {
            Some(&i) => {
                if !body.is_empty() {
                    let _ = write!(persons[i].1, "/* More of {}, further on in the program */\n{body}", u.name);
                }
            }
            None => {
                person_at.insert(file.to_ascii_lowercase(), persons.len());
                persons.push((file, format!("/* {}: {} */\n#include \"../include/context.h\"\n\n{body}", u.name, u.source)));
            }
        }
    }
    let fn_files: BTreeSet<&str> = split.functions.iter().map(|f| f.file.as_str()).collect();
    let mut d = String::from("/* Everything that isn't a function: data, headers, absolute symbols */\n");
    for (name, _) in split.files.iter().filter(|(n, _)| !fn_files.contains(n.as_str()) && !extra.contains(&n.as_str())) {
        let _ = writeln!(d, "INCLUDE_ASM(\"{name}\");");
    }
    files.push((format!("{SKELETON_DIR}/data.c"), d.replacen("*/\n", "*/\n#include \"../../include/context.h\"\n\n", 1)));
    files.extend(persons);
    files.push(("src/data.c".into(), d.replacen("*/\n", "*/\n#include \"../include/context.h\"\n\n", 1)));
    files
}

/// Where the skeleton build's own C files are, apart from the person's in `src/`.
pub const SKELETON_DIR: &str = "context/skeleton";

/// The extensions of source and header files a unit's name may carry.
const SOURCE_EXTENSIONS: &[&str] = &["c", "cpp", "cc", "cxx", "c++", "h", "hpp", "hh", "hxx", "inl"];

/// Whether a file name is a C++ source file's (not a header's, which C uses too).
pub fn is_cpp_file(name: &str) -> bool {
    name.rsplit_once('.').is_some_and(|(_, e)| matches!(e.to_ascii_lowercase().as_str(), "cpp" | "cc" | "cxx" | "c++"))
}

/// The file in `src/` for a unit: the name its author gave it (`evergame.cpp`, `SArray.h`), else
/// the unit's name as a C++ file in a C++ program and a C file in a C one.
fn unit_file(unit: &str, cpp: bool) -> String {
    let last = unit.rsplit(['/', '\\']).next().unwrap_or(unit);
    match last.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && SOURCE_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str()) => {
            format!("{}.{}", safe_file(stem), ext.to_ascii_lowercase().replace('+', "p"))
        }
        _ => format!("{}.{}", safe_file(unit), if cpp { "cpp" } else { "c" }),
    }
}

/// Whether a file's text is only a skeleton's: comments, includes and functions still in
/// assembly, with nothing a person wrote.
pub fn is_skeleton_text(text: &str) -> bool {
    let mut in_comment = false;
    text.lines().all(|l| {
        let t = l.trim();
        if in_comment {
            in_comment = !t.contains("*/");
            return true;
        }
        if t.starts_with("/*") {
            in_comment = !t.contains("*/");
            return true;
        }
        t.is_empty() || t.starts_with("#include \"../include/context.h\"") || (t.starts_with("INCLUDE_ASM(\"") && t.ends_with("\");"))
    })
}

/// A unit's name as a file name.
fn safe_file(n: &str) -> String {
    let s: String = n.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' }).take(60).collect();
    if s.is_empty() { "unit".into() } else { s }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reasm::{Options, split};

    /// A unit's file in src/ keeps its author's name and language; one without a name takes the
    /// program's language.
    #[test]
    fn a_units_file_is_named_as_its_author_named_it() {
        assert_eq!(unit_file("evergame.cpp", true), "evergame.cpp");
        assert_eq!(unit_file("SArray.h", true), "SArray.h");
        assert_eq!(unit_file("..\\Source\\Engine.C", false), "Engine.c");
        assert_eq!(unit_file("unit_401000", true), "unit_401000.cpp");
        assert_eq!(unit_file("unit_401000", false), "unit_401000.c");
        assert!(is_cpp_file("evergame.cpp") && !is_cpp_file("SArray.h") && !is_cpp_file("drv.c"));
        assert!(is_skeleton_text("/* a.cpp: x */\n#include \"../include/context.h\"\n\n/* f */\nINCLUDE_ASM(\"asm/f.s\");\n"));
        assert!(!is_skeleton_text("/* a */\nint f(void) { return 1; }\n"));
    }
    use craft_anything_disasm::{Limits, NoControl};
    use std::sync::Arc;

    fn context_of(code: Vec<u8>, starts: &[u64]) -> Context {
        let mut img = Image::raw_as(Arc::from(code), Mode::X64, 0x1000);
        img.bin.function_starts.extend_from_slice(starts);
        img.bin.format = craft_anything_formats::Format::Elf;
        let prog = match Program::analyze(&img, &Limits::default(), &NoControl) {
            Ok(p) => p,
            Err(e) => panic!("{e}"),
        };
        let s = match split(&img, &prog, &Options { original: "o".into(), ..Options::default() }) {
            Ok(s) => s,
            Err(e) => panic!("{e}"),
        };
        context(&[(&img, &prog)], &s)
    }

    #[test]
    fn an_argument_passed_on_counts_only_as_far_as_the_callee_takes() {
        // f: call g; ret.   g: mov eax, edi; ret. f passes its first argument on to g.
        let cx = context_of(vec![0xE8, 0x01, 0, 0, 0, 0xC3, 0x89, 0xF8, 0xC3], &[0x1000, 0x1006]);
        let params = |e: u64| cx.prototypes.iter().find(|p| p.entry == e).map(|p| p.params.clone());
        assert_eq!(params(0x1006), Some(vec!["rdi".to_string()]));
        assert_eq!(params(0x1000), Some(vec!["rdi".to_string()]));
    }

    #[test]
    fn a_c_keyword_is_no_function_name() {
        assert_eq!(c_name("char"), None);
        assert_eq!(c_name("__libc_start_main"), None);
        assert_eq!(c_name("charAt").as_deref(), Some("charAt"));
    }

    #[test]
    fn a_name_made_from_an_address_is_no_name() {
        assert!(generated("sub_5004") && generated("FUN_08000abc"));
        assert!(!generated("sub_") && !generated("sub_main") && !generated("luaV_execute"));
    }

    #[test]
    fn a_source_file_name_is_found_in_its_string() {
        assert_eq!(source_file("d:\\a01\\_work\\src\\vcruntime\\gs_support.c").as_deref(), Some("gs_support.c"));
        assert_eq!(source_file("lvm.c"), Some("lvm.c".into()));
        assert_eq!(source_file("version 1.2"), None);
        assert_eq!(source_file("hello.world and more.c"), None);
    }
}

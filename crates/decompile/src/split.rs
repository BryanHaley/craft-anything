//! Opening a project's split folder: the original program, where its code starts, which functions
//! are a library's, and the compiler that made it.

use crate::Studied;
use crate::compiler::Compiler;
use crate::image::Image;
use crate::object::{Compiled, Object, Refers};
use crate::program::Program;
use crate::reach::Module;
use crate::score::{Score, Target, address_in, compare};
use crate::shape::Shapes;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub struct Split {
    pub studied: Studied,
    /// Functions a library brought, by entry.
    pub library: BTreeSet<u32>,
    /// Stretches of code that are all library.
    pub library_blocks: Vec<(u32, u32)>,
    /// The libraries it was linked with.
    pub libraries: crate::whole::Libraries,
    pub compiler: Compiler,
    targets: BTreeMap<u32, Target>,
}

impl std::ops::Deref for Split {
    type Target = Studied;

    fn deref(&self) -> &Studied {
        &self.studied
    }
}

fn json(path: &Path) -> Result<Value, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
}

fn words(v: &Value, key: &str) -> Vec<String> {
    v.get(key).and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default()
}

/// Where code starts in a 32-bit Windows program besides the starts known: what nothing calls by an
/// address in the code, and what that leads to.
pub fn missed(program: Vec<u8>, known: &BTreeSet<u32>) -> BTreeSet<u32> {
    let Some(image) = Image::pe(program) else { return BTreeSet::new() };
    let mut p = Program::new(image, known, BTreeMap::new());
    all_starts(&mut p, known, &BTreeMap::new()).difference(known).copied().collect()
}

/// The starts known and those `p` turns out to have, with `p` read again from all of them.
fn all_starts(p: &mut Program, known: &BTreeSet<u32>, names: &BTreeMap<u32, String>) -> BTreeSet<u32> {
    let mut starts = known.clone();
    for _ in 0..8 {
        let before = starts.len();
        starts.extend(crate::cover::starts(p));
        if starts.len() == before {
            break;
        }
        *p = Program::new(std::mem::take(&mut p.image), &starts, names.clone());
    }
    starts
}

/// Where each name a function uses is, and where the original has the functions its object has a copy of.
pub type Named = (Vec<(String, u32)>, BTreeMap<String, u32>);

impl Split {
    pub fn open(folder: &Path) -> Result<Self, String> {
        let original = folder.join("original.bin");
        let bytes = std::fs::read(&original).map_err(|e| format!("{}: {e}", original.display()))?;
        let image = Image::pe(bytes).ok_or_else(|| format!("{} isn't a 32-bit Windows program", original.display()))?;
        let split = json(&folder.join("reasm.json"))?;
        let entry = |f: &Value| f.get("entry").and_then(Value::as_u64).and_then(|e| u32::try_from(e).ok());
        let list = |v: &Value| v.get("functions").and_then(Value::as_array).cloned().unwrap_or_default();
        let starts: BTreeSet<u32> = list(&split).iter().filter_map(entry).collect();
        let (mut library, mut names) = (BTreeSet::new(), BTreeMap::new());
        if let Ok(l) = json(&folder.join("library.json")) {
            for f in list(&l) {
                let Some(e) = entry(&f) else { continue };
                if f.get("library_name").and_then(Value::as_str).is_some_and(of_any_file) {
                    continue;
                }
                library.insert(e);
                if let Some(n) = f.get("library_name").and_then(Value::as_str) {
                    names.insert(e, n.to_string());
                }
            }
        }
        let mut libs = crate::whole::Libraries::of(folder);
        for (e, n) in libs.settle(&image) {
            if std::env::var_os("SETTLED").is_some() {
                eprintln!("settled {e:08x} {} {n}", names.get(&e).map_or("", |n| n));
            }
            names.insert(e, n);
        }
        for e in libs.doubt(&image) {
            library.remove(&e);
            names.remove(&e);
        }
        let compiler = compiler(folder)?;
        let libraries: Vec<PathBuf> = compiler.include.iter().filter_map(|i| Some(i.parent()?.join("lib"))).collect();
        let helpers = crate::facts::helper_code(&libraries);
        for e in starts.iter().filter(|e| !names.contains_key(e)).copied().collect::<Vec<_>>() {
            let is = |c: &crate::facts::Code| image.read(e, c.len()).is_some_and(|b| b.iter().zip(c).all(|(b, c)| c.is_none_or(|c| c == *b)));
            if let Some((n, _)) = helpers.iter().find(|h| is(&h.1)) {
                names.insert(e, (*n).to_string());
            }
        }
        let mut program = Program::new(image, &starts, names.clone());
        // What the split missed, and what those lead to.
        all_starts(&mut program, &starts, &names);
        let library_blocks = blocks(&program, &library);
        // What a split didn't recognise of the library, by its code.
        libs.import(&program.image, &libraries);
        let unsaid = |e: &&u32| !program.names.contains_key(e) && library_blocks.iter().any(|b| (b.0..=b.1).contains(*e));
        let places: BTreeSet<u32> = program.functions.keys().filter(unsaid).copied().collect();
        let had = libs.known.len();
        libs.look(&program, &places, crate::whole::SURE);
        for k in &libs.known[had..] {
            library.insert(k.at);
            program.names.insert(k.at, k.name.clone());
        }
        program.known = program.names.iter().filter(|n| !crate::library::in_place(n.1)).filter_map(|(a, n)| Some((*a, crate::library::known(n)?))).collect();
        // The library files that came with the program, where they're there.
        let modules: Vec<Module> = std::fs::read_dir(folder.join("modules"))
            .into_iter()
            .flat_map(|l| l.flatten())
            .filter_map(|e| Some(Module::read(&e.file_name().to_string_lossy(), Image::pe(std::fs::read(e.path()).ok()?)?)))
            .collect();
        let shapes = Shapes::beside(&program, &crate::facts::import_sizes(&libraries), &modules);
        let mut s =
            Self { studied: Studied { program, shapes, list: Vec::new() }, library, library_blocks, compiler, targets: BTreeMap::new(), libraries: libs };
        s.studied.list = s.own();
        s.targets = s.own().into_iter().filter_map(|e| Some((e, Target::new(&s.program, s.program.functions.get(&e)?)))).collect();
        Ok(s)
    }

    /// The program's own functions: neither a library's nor in a stretch of library code, nor
    /// the clean-up code compilers put after everything else.
    pub fn own(&self) -> Vec<u32> {
        let last = self.library_blocks.iter().map(|b| b.0).max().unwrap_or(u32::MAX);
        let stubs = crate::cover::stubs(&self.program);
        let inside = |e: u32| self.library_blocks.iter().any(|b| e >= b.0 && e <= b.1);
        let not = |e: &u32| self.library.contains(e) || stubs.contains(e) || inside(*e);
        let mut own: BTreeSet<u32> = self.program.functions.keys().copied().filter(|e| *e < last && !not(e)).collect();
        // What makes the program's own variables before it starts, and what ends them, comes after
        // the library: it uses what the program's other functions use, or one of these calls it.
        let ends: BTreeSet<u32> = self.program.exceptions.iter().flat_map(|(h, t)| t.unwind.iter().map(|u| u.1).chain([*h])).collect();
        let mut later: Vec<(u32, BTreeSet<u32>)> = Vec::new();
        for (e, f) in self.program.functions.range(last..).filter(|f| !not(f.0) && !ends.contains(f.0)) {
            later.push((*e, self.uses(f)));
        }
        let mut used: BTreeSet<u32> = own.iter().filter_map(|e| self.program.functions.get(e)).flat_map(|f| self.uses(f)).collect();
        let theirs: BTreeSet<u32> = self.program.functions.iter().filter(|f| not(f.0)).flat_map(|f| self.uses(f.1)).collect();
        used.retain(|a| !theirs.contains(a));
        loop {
            let (new, rest): (Vec<_>, Vec<_>) = later.into_iter().partition(|(e, u)| used.contains(e) || u.iter().any(|a| used.contains(a) || own.contains(a)));
            later = rest;
            if new.is_empty() {
                return own.into_iter().collect();
            }
            for (e, u) in new {
                own.insert(e);
                used.extend(u.into_iter().filter(|a| !theirs.contains(a)));
            }
        }
    }

    /// Every place a function's code names.
    fn uses(&self, f: &crate::program::Function) -> BTreeSet<u32> {
        let mut out = BTreeSet::new();
        for i in self.program.instructions(f) {
            if i.is_call_near() || i.is_jmp_near() {
                out.insert(i.near_branch32());
            }
            out.extend((0..i.op_count()).filter(|k| i.op_kind(*k) == iced_x86::OpKind::Immediate32).map(|_| i.immediate32()));
            if i.memory_displ_size() == 4 {
                out.insert(i.memory_displacement32());
            }
        }
        out.retain(|a| self.program.image.mapped(*a) && !f.contains(*a));
        out
    }

    /// What every byte of the program's code is.
    pub fn cover(&self) -> Vec<crate::cover::Piece> {
        let own: BTreeSet<u32> = self.own().into_iter().collect();
        crate::cover::cover(&self.program, &|e| !own.contains(&e))
    }

    pub fn target(&self, entry: u32) -> Target {
        self.targets.get(&entry).cloned().or_else(|| Some(Target::new(&self.program, self.program.functions.get(&entry)?))).unwrap_or_default()
    }

    /// The object's function that stands for `entry`: the one carrying its address, else the only one.
    pub fn compiled(&self, entry: u32, o: &Object) -> Option<Compiled> {
        o.function(Self::own_name(entry, o)?)
    }

    fn own_name(entry: u32, o: &Object) -> Option<&str> {
        let named = o.functions().find(|n| address_in(n) == Some(entry));
        let mut all = o.functions();
        let only = all.next().filter(|_| all.next().is_none());
        named.or(only)
    }

    /// Where the original's code that destroys a function's objects starts.
    fn cleanup(&self, entry: u32) -> Option<u32> {
        let handler =
            self.program.instructions(self.program.functions.get(&entry)?).iter().take(14).find_map(|i| self.program.exceptions.get(&i.immediate32()))?;
        handler.unwind.iter().map(|u| u.1).filter(|a| *a != 0).min()
    }

    /// Where each name an exactly matching function uses is, going by the original's own bytes:
    /// what a linker needs to put the function back in its place. Not what the object holds itself.
    /// `None` when it can't be said for one of them.
    pub fn places(&self, entry: u32, o: &Object) -> Option<Vec<(String, u32)>> {
        let name = Self::own_name(entry, o)?;
        let code = o.function(name)?;
        let mut out = self.places_in(entry, &code);
        // The functions of a table of virtual ones are where the original's says.
        for (at, (r, _)) in &code.refs {
            if let Refers::Symbol { name, add, content: Some(_) } = r
                && name.starts_with("??_7")
                && let Some(table) = self.program.image.u32(entry.wrapping_add(*at)).map(|t| t.wrapping_sub(*add))
            {
                out.extend(o.held(name).into_iter().filter_map(|(k, n)| Some((n, self.program.image.u32(table.wrapping_add(k))?))));
            }
        }
        if let Some(c) = o.cleanup(name) {
            let start = self.cleanup(entry).filter(|s| self.same_but_places(*s, &c));
            match start {
                Some(s) => out.extend(self.places_in(s, &c)),
                None => {
                    for (r, _) in c.refs.values() {
                        if let Refers::Symbol { name, content: None, .. } = r {
                            // What the compiler gives every such piece itself is the library's.
                            match address_in(name) {
                                Some(a) => out.push((name.clone(), a)),
                                None if name.contains("CxxFrameHandler") || name.starts_with(['$', '_']) && name.contains('$') => {}
                                None => return None,
                            }
                        }
                    }
                }
            }
        }
        // What the object has of its own beside the function, as a helper class's destructor called
        // and not put inline, uses names too.
        let known: BTreeSet<String> = out.iter().map(|p| p.0.clone()).collect();
        for name in o.missing().filter(|n| !known.contains(*n)) {
            match address_in(name) {
                Some(a) => out.push((name.to_string(), a)),
                None if name.starts_with("??") => return None,
                None => {}
            }
        }
        Some(out)
    }

    /// What [`Split::places`] and [`Split::copies`] are for a function whose code isn't the
    /// original's, so that its bytes don't say what is where: the addresses its names carry. `None`
    /// when the object doesn't have the function. A name without one is the linker's to find.
    pub fn named(&self, entry: u32, o: &Object) -> Option<Named> {
        let name = Self::own_name(entry, o)?;
        let places = o.missing().filter_map(|n| Some((n.to_string(), address_in(n)?))).collect();
        let copies = o.functions().filter(|n| *n != name).filter_map(|n| Some((n.to_string(), address_in(n)?)));
        Some((places, copies.filter(|(_, a)| self.program.functions.contains_key(a)).collect()))
    }

    /// The names of functions the object has a copy of beside `entry`'s and that `entry` uses (a
    /// callee put in front, a helper class's destructor), and where the original has each: its own
    /// is the one to call.
    pub fn copies(&self, entry: u32, o: &Object) -> BTreeMap<String, u32> {
        let Some((name, code)) = Self::own_name(entry, o).and_then(|n| Some((n, o.function(n)?))) else { return BTreeMap::new() };
        let mut all = self.places_in(entry, &code);
        if let Some(c) = o.cleanup(name)
            && let Some(s) = self.cleanup(entry).filter(|s| self.same_but_places(*s, &c))
        {
            all.extend(self.places_in(s, &c));
        }
        let here: BTreeSet<&str> = o.functions().filter(|n| *n != name).collect();
        all.into_iter().filter(|(n, a)| here.contains(n.as_str()) && self.program.functions.contains_key(a)).collect()
    }

    /// Whether the original has a piece's code at an address, but for what a linker fills in.
    fn same_but_places(&self, at: u32, c: &Compiled) -> bool {
        let filled = |k: u32| c.refs.range(k.saturating_sub(3)..=k).next().is_some();
        self.program.image.read(at, c.code.len()).is_some_and(|b| b.iter().zip(&c.code).enumerate().all(|(k, (a, b))| a == b || filled(k as u32)))
    }

    /// The names a function that came out the same uses, by where they are in the original.
    pub fn names_used(&self, entry: u32, o: &Object) -> std::collections::HashMap<String, u32> {
        let exact = self.score(entry, o).is_some_and(|s| s.exact);
        if exact { self.places(entry, o).into_iter().flatten().collect() } else { Default::default() }
    }

    /// The table of functions the original's function puts in an object, where it has those that are
    /// known of a compiled one.
    pub fn table_like(&self, entry: u32, held: &[(u32, String)]) -> Option<u32> {
        let known: Vec<(u32, u32)> = held.iter().filter_map(|(k, n)| Some((*k, address_in(n)?))).collect();
        self.tables(entry).into_iter().find(|t| !known.is_empty() && known.iter().all(|(k, a)| self.program.image.u32(t + k) == Some(*a)))
    }

    /// The tables of functions the original's function names, in the order it does.
    fn tables(&self, entry: u32) -> Vec<u32> {
        let mut out = Vec::new();
        for i in self.program.functions.get(&entry).map(|f| self.program.instructions(f)).unwrap_or_default() {
            let at = i.immediate32();
            if i.op_count() == 2 && !out.contains(&at) && !crate::types::slots(&self.program, at).is_empty() {
                out.push(at);
            }
        }
        out
    }

    /// Which of the original's tables each of a compiled function's is, where they're as many: both
    /// name them in the same order.
    pub fn tables_in_order(&self, entry: u32, c: &Compiled) -> std::collections::HashMap<String, u32> {
        let mut ours: Vec<&String> = Vec::new();
        for (r, _) in c.refs.values() {
            if let Refers::Symbol { name, .. } = r
                && name.starts_with("??_7")
                && !ours.contains(&name)
            {
                ours.push(name);
            }
        }
        let theirs = self.tables(entry);
        if ours.len() == theirs.len() { ours.into_iter().cloned().zip(theirs).collect() } else { Default::default() }
    }

    fn places_in(&self, start: u32, c: &Compiled) -> Vec<(String, u32)> {
        let mut out = Vec::new();
        for (at, (r, relative)) in &c.refs {
            if let Refers::Symbol { name, add, content: None } = r
                && let Some(word) = self.program.image.u32(start.wrapping_add(*at))
            {
                let to = if *relative { word.wrapping_add(start).wrapping_add(at + 4) } else { word };
                out.push((name.clone(), to.wrapping_sub(*add)));
            }
        }
        out
    }

    pub fn score(&self, entry: u32, o: &Object) -> Option<Score> {
        let c = self.compiled(entry, o)?;
        let f = self.program.functions.get(&entry)?;
        match self.targets.get(&entry) {
            Some(t) => Some(compare(&self.program, f, t, &c)),
            None => Some(compare(&self.program, f, &Target::new(&self.program, f), &c)),
        }
    }
}

/// Whether a name is one the compiler makes up for what sets up a file's variables. Such a function
/// is much the same in every program that has a variable with a constructor, so one that looks like
/// a library's needn't be it.
pub fn of_any_file(name: &str) -> bool {
    name.trim_start_matches('_').strip_prefix("$E").is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()))
}

/// Stretches where almost every function is a recognised library one: a linker puts a library's
/// objects together, so what sits among them is library code too, recognised or not.
fn blocks(p: &Program, library: &BTreeSet<u32>) -> Vec<(u32, u32)> {
    let all: Vec<u32> = p.functions.keys().copied().collect();
    let mut out: Vec<(u32, u32)> = Vec::new();
    let (mut start, mut last, mut hits, mut misses) = (None, 0, 0usize, 0usize);
    for e in all.iter().chain([&u32::MAX]) {
        if library.contains(e) {
            start.get_or_insert(*e);
            last = *e;
            hits += 1;
            misses = 0;
        } else {
            misses += 1;
        }
        if misses > 40 || *e == u32::MAX {
            if let Some(s) = start.filter(|_| hits >= 100) {
                out.push((s, last));
            }
            (start, hits, misses) = (None, 0, 0);
        }
    }
    out
}

fn compiler(folder: &Path) -> Result<Compiler, String> {
    let h = json(&folder.join("hybrid.json"))?;
    let program = h.get("compiler").and_then(|c| c.get("program")).and_then(Value::as_str).ok_or("hybrid.json names no compiler")?;
    let program = PathBuf::from(program);
    let root = program.parent().and_then(Path::parent).map(Path::to_path_buf).unwrap_or_default();
    let mut flags = words(&h, "flags");
    flags.extend(words(&h, "extra_flags"));
    let mut include: Vec<PathBuf> =
        ["include", "DirectX81/include", "PlatformSDK/include", "atlmfc/include"].iter().map(|d| root.join(d)).filter(|p| p.is_dir()).collect();
    include.push(folder.join("include"));
    Ok(Compiler { program, flags, include, work: std::env::temp_dir().join("craft-decompile") })
}

//! A program with its functions compiled again in the places of the original's, each keeping its
//! address: one that's longer goes behind the program, and a jump to it takes its place. With
//! nothing left out this is a whole program with none of the original's code.

use crate::bench::Bench;
use crate::brew;
use crate::field::{Form, Order};
use crate::laid::{self, Laid};
use crate::windows;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

/// What came of it.
#[derive(Debug, Default)]
pub struct Placed {
    pub program: Vec<u8>,
    /// Functions of ours in it.
    pub functions: usize,
    /// Those of them with a jump in their place.
    pub moved: BTreeMap<u32, u32>,
    /// Why others aren't.
    pub left: BTreeMap<u32, String>,
    /// What the compiler's library was asked for that the original never used.
    pub supplied: Vec<String>,
}

/// A program open for changes: bytes by address, with room behind.
struct Open {
    first: u32,
    bytes: Vec<u8>,
    /// Places that hold an address the loader corrects.
    corrected: BTreeSet<u32>,
    order: Order,
}

impl Open {
    fn at(&self, a: u32) -> usize {
        a.wrapping_sub(self.first) as usize
    }

    fn end(&mut self, align: usize) -> u32 {
        self.bytes.resize(self.bytes.len().next_multiple_of(align), 0);
        self.first + self.bytes.len() as u32
    }
}

/// ARM code's way to Thumb code that's called as ARM code is: `ldr ip, [pc, #4]; add ip, ip, pc;
/// bx ip` and how far it is.
const WAY: [u32; 3] = [0xe59f_c004, 0xe08c_c00f, 0xe12f_ff1c];
/// A processor's jump, and where its distance goes.
const JUMPS: &[(&str, &[u8], usize, Form)] =
    &[("arm", &[0, 0, 0, 0xea], 0, Form::Branch { word: 4, mask: 0xff_ffff, shift: 2, from: Some(8) }), ("x64", &[0xe9, 0, 0, 0, 0], 1, Form::Far(4, 4))];
/// An instruction nothing can go on past, where code was.
const NOTHING: &[(&str, &[u8])] = &[("arm", &[0xf0, 0, 0xf0, 0xe7]), ("x64", &[0xcc])];

/// The kinds of file a program can be put together in again.
enum File {
    Brew(brew::Module),
    Windows(windows::Program),
}

struct Work<'a> {
    b: &'a Bench,
    open: Open,
    /// What each new piece of code or data starts at a multiple of.
    align: u32,
    /// How frames are unwound in the new code, where a program has tables for it: from its start.
    frames: Vec<windows::Frame>,
    /// Where a library's functions are, with the lowest bit for Thumb code.
    library: HashMap<String, u32>,
    ways: HashMap<u32, u32>,
    members: Option<Rc<Vec<Laid>>>,
    out: Placed,
}

/// Put `all`, each function's object with its names placed, in the program. `bare` takes the
/// original's code away first, so that what isn't ours or a library's isn't there.
pub fn put(b: &Bench, all: &[(u32, &Laid)], bare: bool) -> Result<Placed, String> {
    let l = &b.any.laid;
    let order = Order { big: l.image.big };
    let (file, open) = if let Some(m) = brew::Module::read(&b.bytes) {
        let mut bytes = m.body.clone();
        // Cleared memory is written out, so that code can come behind it.
        bytes.resize(bytes.len() + m.cleared as usize, 0);
        let corrected = m.corrected.iter().map(|a| a + brew::BASE).collect();
        (File::Brew(m), Open { first: brew::BASE, bytes, corrected, order })
    } else if let Some(mut p) = windows::Program::read(&b.bytes) {
        let bytes = std::mem::take(&mut p.memory);
        (File::Windows(p), Open { first: l.gp, bytes, corrected: BTreeSet::new(), order })
    } else {
        return Err("functions can't be put in this kind of program yet".into());
    };
    let align = if matches!(file, File::Windows(_)) { 16 } else { 4 };
    let mut w = Work { b, open, align, frames: Vec::new(), library: HashMap::new(), ways: HashMap::new(), members: None, out: Placed::default() };
    w.know();
    if bare {
        w.clear();
    }
    for (e, made) in all {
        if let Err(why) = w.function(*e, made, bare) {
            w.out.left.insert(*e, why);
        }
    }
    let end = w.open.end(4) - w.open.first;
    w.out.program = match file {
        File::Brew(mut m) => {
            m.body = w.open.bytes;
            m.body.resize(end as usize, 0);
            m.cleared = 0;
            m.corrected = w.open.corrected.iter().map(|a| a - brew::BASE).collect();
            m.write().ok_or("the module can't be written")?
        }
        File::Windows(mut p) => {
            p.memory = w.open.bytes;
            for a in w.open.corrected.iter().map(|a| a - l.gp) {
                let (to, base) = (w.open.order.get(&p.memory, a as usize, 8).unwrap_or(0) as u32, p.base());
                windows::Program::whole(&mut p.memory, a, to, base).ok_or("an address outside the program")?;
                p.corrected.push(a);
            }
            if bare {
                // What was there is gone, with the pieces of it for when something's thrown.
                let own = |a: u32| b.any.program.functions.range(..=a).next_back().is_some_and(|f| a < f.1.end);
                p.frames.retain(|f| !own(f[0] + l.gp) && !l.cleanups.contains_key(&(f[0] + l.gp)));
            }
            p.frames.extend(&w.frames);
            p.write().ok_or("the program has no room for one more section")?
        }
    };
    Ok(w.out)
}

impl Work<'_> {
    /// The library's functions by name, and the ways to those in Thumb code.
    fn know(&mut self) {
        for p in &self.b.library {
            for f in &p.functions {
                let thumb = p.thumb.iter().rfind(|t| t.0 <= f.at).is_some_and(|t| t.1);
                self.library.entry(f.name.clone()).or_insert(f.at | u32::from(thumb));
            }
        }
        let l = &self.b.any.laid;
        let named: BTreeSet<u32> = self.library.values().map(|a| a & !1).collect();
        for (a, n) in l.missing.iter().filter(|m| !named.contains(m.0)) {
            if let Some(to) = self.library.get(n) {
                self.ways.insert(to & !1, *a);
            }
        }
    }

    /// Take the code of every function of the program's own away.
    fn clear(&mut self) {
        let l = &self.b.any.laid;
        let Some((_, nothing)) = NOTHING.iter().find(|n| n.0 == l.processor) else { return };
        let all: Vec<(u32, u32)> = self.b.any.program.functions.values().map(|f| (f.entry, f.end)).chain(l.pieces.iter().map(|p| (*p.0, *p.1))).collect();
        for (start, end) in all {
            let (from, to) = (self.open.at(start), self.open.at(end));
            if let Some(b) = self.open.bytes.get_mut(from..to) {
                b.iter_mut().zip(nothing.iter().cycle()).for_each(|(b, n)| *b = *n);
            }
            self.open.corrected.retain(|a| !(start..end).contains(a));
        }
    }

    fn function(&mut self, e: u32, made: &Laid, bare: bool) -> Result<(), String> {
        let at = self.b.made_of(e, made).ok_or("its object doesn't have it")?;
        let first = made.image.section(at).ok_or("its object doesn't have it")?;
        // Only the function itself and what it reads: what's compiled along with it stays where it is.
        let mut need: Vec<u32> = Vec::new();
        let mut todo = vec![first.va];
        // How each piece of its code is unwound: the piece, and where that's told.
        let told = unwound(made);
        while let Some(s) = todo.pop() {
            if need.contains(&s) {
                continue;
            }
            need.push(s);
            todo.extend(told.iter().filter(|t| t.code == s).map(|t| t.how));
            let Some(size) = made.image.section(s).map(|s| s.size) else { continue };
            for x in made.fixes.range(s..s + size).map(|f| f.1) {
                if self.named(made, x)?.is_none()
                    && let Some(other) = made.image.section(x.symbol)
                {
                    todo.push(other.va);
                }
            }
        }
        let size = |s: &u32| made.image.section(*s).map_or(0, |x| x.size.next_multiple_of(self.align));
        let (whole, room): (u32, u32) = (need.iter().map(size).sum(), self.b.any.laid.extent(e));
        // One that came out the same is there already.
        if !bare && self.b.near(e, made).is_some_and(|n| n.exact) {
            self.out.functions += 1;
            return Ok(());
        }
        let base = if bare && whole <= room && at == first.va {
            e
        } else {
            let base = self.open.end(self.align as usize);
            self.open.bytes.resize(self.open.bytes.len() + whole as usize, 0);
            base
        };
        let mut places: BTreeMap<u32, u32> = BTreeMap::new();
        let mut next = base;
        for s in &need {
            places.insert(*s, next);
            next += size(s);
        }
        for (s, to) in &places {
            let Some(section) = made.image.section(*s) else { continue };
            let mut code = made.image.data.get(section.offset as usize..(section.offset + section.raw) as usize).unwrap_or_default().to_vec();
            code.resize(section.size as usize, 0);
            for (a, x) in made.fixes.range(*s..s + section.size) {
                let inside = || {
                    let other = made.image.section(x.symbol)?;
                    Some((places.get(&other.va)? + (x.symbol - other.va)).wrapping_add(x.add as u32))
                };
                let target = self.named(made, x)?.or_else(inside).ok_or("it uses what nobody knows the place of")?;
                let here = to + (a - s);
                let target = if matches!(x.form, Form::Branch { .. }) && target & 1 == 1 { self.way(target) } else { target };
                // The file says how far from its start each of these is, and the loader adds where it is.
                let target = if matches!(x.form, Form::Whole(_)) {
                    self.open.corrected.insert(here);
                    target.wrapping_sub(self.open.first)
                } else {
                    target
                };
                let gp = self.b.any.laid.gp;
                x.form.write(self.open.order, &mut code, (a - s) as usize, here, target, gp).ok_or("a place outside its section")?;
            }
            let from = self.open.at(*to);
            self.open.bytes.get_mut(from..from + code.len()).ok_or("no room")?.copy_from_slice(&code);
        }
        for t in told.iter().filter(|t| places.contains_key(&t.code)) {
            let at = |a: u32, s: u32| places.get(&s).map(|p| p + (a - s) - self.open.first);
            if let (Some(from), Some(how)) = (at(t.from, t.code), at(t.at, t.how)) {
                self.frames.push([from, from + t.size, how]);
            }
        }
        let start = places.get(&first.va).copied().unwrap_or(base) + (at - first.va);
        if start != e {
            let (_, jump, k, form) = JUMPS.iter().find(|j| j.0 == self.b.any.laid.processor).ok_or("no jump is known for its processor")?;
            let mut jump = jump.to_vec();
            form.write(self.open.order, &mut jump, *k, e + *k as u32, start, 0).ok_or("no jump")?;
            let from = self.open.at(e);
            self.open.bytes.get_mut(from..from + jump.len()).ok_or("no room")?.copy_from_slice(&jump);
            self.out.moved.insert(e, start);
        }
        self.out.functions += 1;
        Ok(())
    }

    /// Where something with a name is in the program; None for what's in the object itself.
    fn named(&mut self, made: &Laid, x: &laid::Fix) -> Result<Option<u32>, String> {
        if let Some(a) = x.name.as_deref().and_then(|n| self.b.any.address_of(n, None)) {
            return Ok(Some(a.wrapping_add(x.add as u32)));
        }
        let Some(n) = made.missing.get(&x.symbol) else {
            // The compiler's own copy of a class's table is the original's too.
            let table = made.image.section(x.symbol).filter(|s| s.name.contains("VTABLE"));
            let place = table.and_then(|s| Some(self.b.any.address_of(&s.name, None)? + (x.symbol - s.va)));
            return Ok(place.map(|t| t.wrapping_add(x.add as u32)));
        };
        let l = &self.b.any.laid;
        // Where a Windows program is, which its linker has a name for.
        if l.coff && n == "__ImageBase" {
            return Ok(Some(l.gp.wrapping_add(x.add as u32)));
        }
        // The program's own before what else a library has of that name.
        let same = |b: &&String| b.trim_start_matches('_') == n.trim_start_matches('_');
        let slot = |a: u32| l.coff && l.image.mapped(a) && !l.image.is_code(a);
        if let Some(n) = n.strip_prefix("__imp_") {
            let at = l.missing.iter().find(|m| m.1 == n && slot(*m.0)).map(|m| *m.0);
            return at.map(|a| Some(a.wrapping_add(x.add as u32))).ok_or_else(|| format!("nobody knows where {n} comes from"));
        }
        let own = || l.missing.iter().filter(|m| same(&m.1)).map(|m| *m.0).min_by_key(|a| slot(*a));
        let known = self.library.get(n).copied().or_else(own).or_else(|| self.b.library.iter().find_map(|p| p.uses.get(n).copied()));
        let mut a = known.or_else(|| self.supply(n)).ok_or_else(|| format!("nobody knows {n}"))?;
        // What's only there by way of its slot is called by a jump through that.
        if slot(a) && made.functions.iter().all(|f| f.at != x.symbol) && matches!(x.form, Form::Far(..)) && calls(made, x) {
            a = self.through(a);
        }
        Ok(Some(a.wrapping_add(x.add as u32)))
    }

    /// A jump to what the slot at `to` has the address of: `jmp [rip + n]`.
    fn through(&mut self, to: u32) -> u32 {
        if let Some(a) = self.ways.get(&to) {
            return *a;
        }
        let at = self.open.end(8);
        self.open.bytes.extend([0xff, 0x25]);
        self.open.bytes.extend(to.wrapping_sub(at + 6).to_le_bytes());
        self.ways.insert(to, at);
        at
    }

    /// Where ARM code calls Thumb code at `to`.
    fn way(&mut self, to: u32) -> u32 {
        if let Some(a) = self.ways.get(&(to & !1)) {
            return *a;
        }
        let at = self.open.end(4);
        let far = to.wrapping_sub(at + 12);
        for w in WAY.iter().chain([&far]) {
            let k = self.open.bytes.len();
            self.open.bytes.resize(k + 4, 0);
            self.open.order.put(&mut self.open.bytes, k, 4, u64::from(*w));
        }
        self.ways.insert(to & !1, at);
        at
    }

    /// What the compiler's own library has for a name the original didn't need, put behind the
    /// program: a linker would take it along.
    fn supply(&mut self, name: &str) -> Option<u32> {
        let all = self.members.take().unwrap_or_else(|| {
            let files: BTreeSet<_> = self.b.library.iter().map(|p| p.archive.clone()).collect();
            Rc::new(files.into_iter().filter_map(|f| laid::read(&std::fs::read(f).ok()?).ok()).flatten().collect())
        });
        self.members = Some(Rc::clone(&all));
        let (m, at) = all.iter().find_map(|m| m.functions.iter().find(|f| !f.local && f.name == name).map(|f| (m, f.at)))?;
        let out = self.take_along(m, at);
        out.inspect(|_| self.out.supplied.push(name.to_string()))
    }

    fn take_along(&mut self, m: &Laid, at: u32) -> Option<u32> {
        let s = m.image.section(at)?;
        let base = self.open.end(8);
        let mut code = m.image.data.get(s.offset as usize..(s.offset + s.raw) as usize)?.to_vec();
        self.open.bytes.resize(self.open.bytes.len() + code.len(), 0);
        for f in m.functions.iter().filter(|f| !f.local && (s.va..s.va + s.size).contains(&f.at)) {
            self.library.entry(f.name.clone()).or_insert((base + (f.at - s.va)) | u32::from(m.is_thumb(f.at)));
        }
        for (a, x) in m.fixes.range(s.va..s.va + s.size) {
            let to = if (s.va..s.va + s.size).contains(&x.to()) {
                base + (x.to() - s.va)
            } else {
                let n = m.missing.get(&x.symbol)?;
                self.library.get(n).copied().or_else(|| self.supply(n))?
            };
            x.form.write(self.open.order, &mut code, (a - s.va) as usize, base + (a - s.va), to, 0)?;
        }
        let from = self.open.at(base);
        self.open.bytes.get_mut(from..from + code.len())?.copy_from_slice(&code);
        Some((base + (at - s.va)) | u32::from(m.is_thumb(at)))
    }
}

/// How one piece of an object's code is unwound.
struct Told {
    /// Its section, and where in the object it starts.
    code: u32,
    from: u32,
    size: u32,
    /// The section that says how, and where in it.
    how: u32,
    at: u32,
}

/// What an object of 64-bit Windows says of each piece of its code: three distances that the linker
/// fills in.
fn unwound(made: &Laid) -> Vec<Told> {
    let mut out = Vec::new();
    for s in made.image.sections.iter().filter(|s| s.name.starts_with(".pdata")) {
        for k in 0..s.raw / 12 {
            let to = |o: u32| made.fixes.get(&(s.va + 12 * k + o)).filter(|x| x.form == Form::Base).map(laid::Fix::to);
            let (Some(from), Some(end), Some(at)) = (to(0), to(4), to(8)) else { continue };
            if let (Some(code), Some(how)) = (made.image.section(from), made.image.section(at)) {
                out.push(Told { code: code.va, from, size: end - from, how: how.va, at });
            }
        }
    }
    out
}

/// Whether a place is the distance in an x64 `call` or `jmp`.
fn calls(made: &Laid, x: &laid::Fix) -> bool {
    made.image.read(x.at.wrapping_sub(1), 1).is_some_and(|b| matches!(b, [0xe8 | 0xe9]))
}

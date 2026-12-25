//! The object files of Borland, Watcom and Microsoft's older compilers (Relocatable Object Module
//! Format, as Intel's and the Tool Interface Standard's documents describe it), and their libraries.

use crate::field::{Form, Order};
use crate::image::Section;
use crate::laid::{self, Fix, Laid, Named};
use std::collections::BTreeMap;

const ORDER: Order = Order { big: false };
/// More than any segment of a program that these compilers were for.
const LARGEST: u32 = 1 << 26;

/// The numbers and names in a record, one after another.
struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn number(&mut self, n: u8) -> Option<u32> {
        let v = ORDER.get(self.b, self.at, n)?;
        self.at += usize::from(n);
        Some(v as u32)
    }

    /// One byte, or two when the first has its highest bit.
    fn index(&mut self) -> Option<usize> {
        let v = self.number(1)? as usize;
        if v & 0x80 == 0 { Some(v) } else { Some((v & 0x7f) << 8 | self.number(1)? as usize) }
    }

    fn name(&mut self) -> Option<String> {
        let n = self.number(1)? as usize;
        let s = self.b.get(self.at..self.at + n)?;
        self.at += n;
        Some(s.iter().map(|c| *c as char).collect())
    }

    fn done(&self) -> bool {
        self.at >= self.b.len()
    }
}

#[derive(Debug, Default)]
struct Segment {
    name: String,
    class: String,
    size: u32,
    align: u32,
    /// Its code runs with 32-bit numbers and addresses.
    wide: bool,
    data: Vec<u8>,
    /// Where what the file gives ends: past it there's only room.
    given: u32,
}

/// What a place is measured to.
#[derive(Debug, Clone, Copy)]
enum Target {
    Segment(usize),
    Group(usize),
    Outside(usize),
}

struct Fixup {
    segment: usize,
    at: u32,
    location: u8,
    /// From the place itself, as a call or jump is.
    relative: bool,
    target: Target,
    add: u32,
}

struct Public {
    segment: usize,
    at: u32,
    name: String,
    local: bool,
}

#[derive(Default)]
struct Module {
    names: Vec<String>,
    segments: Vec<Segment>,
    groups: Vec<Vec<usize>>,
    /// Names from outside, and the size of those that any file may give room to.
    outside: Vec<(String, u32)>,
    publics: Vec<Public>,
    fixups: Vec<Fixup>,
    /// Frames and targets said once for many places.
    threads: [Option<(u8, usize)>; 8],
}

/// Whether bytes are such an object or library.
pub fn is(bytes: &[u8]) -> bool {
    let sum = |n: usize| bytes.get(..n).is_some_and(|b| b.last() == Some(&0) || b.iter().fold(0u8, |a, x| a.wrapping_add(*x)) == 0);
    match bytes {
        [0x80, a, b, n, ..] => {
            let long = usize::from(*a) | usize::from(*b) << 8;
            long == usize::from(*n) + 2 && sum(long + 3)
        }
        [0xf0, a, b, ..] => (usize::from(*a) | usize::from(*b) << 8).wrapping_add(3).is_power_of_two(),
        _ => false,
    }
}

/// Read an object, or each of a library's.
pub fn read(bytes: &[u8]) -> Result<Vec<Laid>, String> {
    if bytes.first() != Some(&0xf0) {
        return module(bytes).map(|(l, _)| vec![l]);
    }
    let page = Reader { b: bytes, at: 1 }.number(2).ok_or("cut short")? as usize + 3;
    let (mut at, mut out) = (page, Vec::new());
    while bytes.get(at) == Some(&0x80) {
        let (l, long) = module(&bytes[at..])?;
        out.push(l);
        at += long.next_multiple_of(page);
    }
    Ok(out)
}

fn module(bytes: &[u8]) -> Result<(Laid, usize), String> {
    let mut m = Module::default();
    let (mut at, mut name) = (0, String::new());
    // The last data, which the places that follow are in: its segment, and where it starts.
    let mut last = (0, 0);
    loop {
        let long = Reader { b: bytes, at: at + 1 }.number(2).ok_or("cut short")? as usize;
        let kind = bytes[at];
        let body = bytes.get(at + 3..(at + 2 + long).max(at + 3)).ok_or("a record that is cut short")?;
        let n = if kind & 1 == 1 { 4 } else { 2 };
        let mut r = Reader { b: body, at: 0 };
        let done = match kind & 0xfe {
            0x80 => r.name().map(|x| name = x),
            0x96 | 0xca => m.names(&mut r),
            0x98 => m.segment(&mut r, n),
            0x9a => m.group(&mut r),
            0x8c | 0xb4 => m.outside(&mut r),
            0xb0 | 0xb8 => m.common(&mut r),
            0x90 | 0xb6 => m.public(&mut r, n, kind & 0xfe == 0xb6),
            0xa0 => m.data(&mut r, n).map(|x| last = x),
            0xa2 => m.repeated(&mut r, n).map(|x| last = x),
            0x9c => m.places(&mut r, n, last),
            0xc2 => return Err("a segment that's kept once".into()),
            _ => Some(()),
        };
        done.ok_or_else(|| format!("a record of kind {kind:02x} that is cut short, at {at:x}"))?;
        at += 3 + long;
        if kind & 0xfe == 0x8a {
            break;
        }
    }
    Ok((m.laid(name)?, at))
}

impl Module {
    fn names(&mut self, r: &mut Reader<'_>) -> Option<()> {
        while !r.done() {
            self.names.push(r.name()?);
        }
        Some(())
    }

    fn named(&self, k: usize) -> String {
        k.checked_sub(1).and_then(|k| self.names.get(k)).cloned().unwrap_or_default()
    }

    fn segment(&mut self, r: &mut Reader<'_>, n: u8) -> Option<()> {
        let kind = r.number(1)?;
        if kind >> 5 == 0 {
            // At an address of its own.
            r.number(3)?;
        }
        let mut size = r.number(n)?;
        if kind & 2 != 0 && n == 2 {
            size = 0x1_0000;
        }
        let (name, class) = (r.index()?, r.index()?);
        let align = [1, 1, 2, 16, 256, 4, 4096, 1][(kind >> 5) as usize];
        self.segments.push(Segment { name: self.named(name), class: self.named(class).to_uppercase(), size, align, wide: kind & 1 == 1, ..Segment::default() });
        (size <= LARGEST).then_some(())
    }

    fn group(&mut self, r: &mut Reader<'_>) -> Option<()> {
        r.index()?;
        let mut list = Vec::new();
        while !r.done() {
            r.number(1)?;
            list.push(r.index()?.checked_sub(1)?);
        }
        self.groups.push(list);
        Some(())
    }

    fn outside(&mut self, r: &mut Reader<'_>) -> Option<()> {
        while !r.done() {
            self.outside.push((r.name()?, 0));
            r.index()?;
        }
        Some(())
    }

    fn common(&mut self, r: &mut Reader<'_>) -> Option<()> {
        // A number of one byte, or of as many as the first says.
        let long = |r: &mut Reader<'_>| match r.number(1)? {
            0x81 => r.number(2),
            0x84 => r.number(3),
            0x88 => r.number(4),
            v => Some(v),
        };
        while !r.done() {
            let name = r.name()?;
            r.index()?;
            let far = r.number(1)? == 0x61;
            let size = long(r)?;
            let size = if far { size.checked_mul(long(r)?)? } else { size };
            self.outside.push((name, size.clamp(1, LARGEST)));
        }
        Some(())
    }

    fn public(&mut self, r: &mut Reader<'_>, n: u8, local: bool) -> Option<()> {
        r.index()?;
        let segment = r.index()?;
        if segment == 0 {
            r.number(2)?;
        }
        while !r.done() {
            let (name, at) = (r.name()?, r.number(n)?);
            r.index()?;
            // A number with a name has no segment.
            if let Some(segment) = segment.checked_sub(1) {
                self.publics.push(Public { segment, at, name, local });
            }
        }
        Some(())
    }

    fn put(&mut self, segment: usize, at: u32, b: &[u8]) -> Option<()> {
        let s = self.segments.get_mut(segment)?;
        let end = at.checked_add(b.len() as u32).filter(|e| *e <= s.size)?;
        if s.data.len() < end as usize {
            s.data.resize(end as usize, 0);
        }
        s.data[at as usize..end as usize].copy_from_slice(b);
        s.given = s.given.max(end);
        Some(())
    }

    fn data(&mut self, r: &mut Reader<'_>, n: u8) -> Option<(usize, u32)> {
        let (segment, at) = (r.index()?.checked_sub(1)?, r.number(n)?);
        self.put(segment, at, r.b.get(r.at..)?)?;
        Some((segment, at))
    }

    fn repeated(&mut self, r: &mut Reader<'_>, n: u8) -> Option<(usize, u32)> {
        fn block(r: &mut Reader<'_>, n: u8, out: &mut Vec<u8>, depth: u32) -> Option<()> {
            let (times, inner) = (r.number(n)?, r.number(2)?);
            let mut once = Vec::new();
            if inner == 0 {
                let long = r.number(1)? as usize;
                once.extend(r.b.get(r.at..r.at + long)?);
                r.at += long;
            } else {
                for _ in 0..inner {
                    block(r, n, &mut once, (depth < 16).then_some(depth + 1)?)?;
                }
            }
            let all = out.len().checked_add(once.len().checked_mul(times as usize)?)?;
            if all > LARGEST as usize {
                return None;
            }
            for _ in 0..times {
                out.extend(&once);
            }
            Some(())
        }
        let (segment, at) = (r.index()?.checked_sub(1)?, r.number(n)?);
        let mut out = Vec::new();
        while !r.done() {
            block(r, n, &mut out, 0)?;
        }
        self.put(segment, at, &out)?;
        Some((segment, at))
    }

    fn places(&mut self, r: &mut Reader<'_>, n: u8, (segment, start): (usize, u32)) -> Option<()> {
        while !r.done() {
            let first = r.number(1)?;
            if first & 0x80 == 0 {
                // Frames are the upper four.
                let (frame, method) = (first & 0x40 != 0, (first >> 2 & 7) as u8);
                let datum = if method < 4 { r.index()? } else { 0 };
                self.threads[(first & 3) as usize + 4 * usize::from(frame)] = Some((method, datum));
                continue;
            }
            let at = (first & 3) << 8 | r.number(1)?;
            let how = r.number(1)?;
            if how & 0x80 == 0 && how >> 4 & 7 < 4 {
                r.index()?;
            }
            let (method, datum) = if how & 8 != 0 { self.threads[(how & 3) as usize]? } else { ((how & 3) as u8, r.index()?) };
            let add = if how & 4 == 0 { r.number(n)? } else { 0 };
            let datum = datum.checked_sub(1)?;
            let target = match method & 3 {
                0 => Target::Segment(datum),
                1 => Target::Group(datum),
                2 => Target::Outside(datum),
                _ => return None,
            };
            self.fixups.push(Fixup { segment, at: start + at, location: (first >> 2 & 0xf) as u8, relative: first & 0x40 == 0, target, add });
        }
        Some(())
    }

    /// Put everything at an address.
    fn laid(self, member: String) -> Result<Laid, String> {
        let mut l = Laid { member, ..Laid::default() };
        let code = |s: &Segment| s.class.ends_with("CODE") || s.class.is_empty() && s.name.to_uppercase().contains("TEXT");
        let short = self.segments.iter().any(|s| code(s) && s.size > 0 && !s.wide);
        if short && self.segments.iter().any(|s| code(s) && s.size > 0 && s.wide) {
            return Err("code of 16 and of 32 bits".into());
        }
        l.processor = if short { crate::short::NAME } else { "x86" };
        l.image.short = short;
        // What only a debugger reads isn't in memory.
        let debug = |s: &Segment| s.name.starts_with("$$") || s.class.contains("DEB") || s.class.contains("DWARF");
        let rank = |s: &Segment| match () {
            () if code(s) => 0,
            () if s.class.contains("CONST") => 1,
            () if s.class.contains("BSS") || s.class.contains("STACK") => 5,
            () => 2,
        };
        let mut order: Vec<usize> = (0..self.segments.len()).filter(|k| self.segments[*k].size > 0 && !debug(&self.segments[*k])).collect();
        order.sort_by_key(|k| (rank(&self.segments[*k]), *k));
        let (mut at, mut last) = (laid::BASE, 0);
        let mut placed: BTreeMap<usize, u32> = BTreeMap::new();
        for k in &order {
            let s = &self.segments[*k];
            if rank(s) != last {
                last = rank(s);
                at = at.next_multiple_of(0x1000);
            }
            at = at.next_multiple_of(s.align.max(16));
            let mut data = s.data[..s.given as usize].to_vec();
            // Microsoft's says it's longer than what it gives.
            if short && code(s) {
                data.resize(s.size as usize, 0);
            }
            let offset = l.image.data.len() as u32;
            l.image.sections.push(Section {
                name: s.name.clone(),
                va: at,
                size: s.size,
                offset,
                raw: data.len() as u32,
                code: code(s),
                writable: rank(s) >= 2,
            });
            l.image.data.extend(data);
            placed.insert(*k, at);
            at = at.checked_add(s.size).ok_or("too big")?;
        }
        let first = at.next_multiple_of(0x1000);
        at = first;
        let mut outside = Vec::new();
        for (name, size) in &self.outside {
            outside.push(at);
            if *size > 0 {
                l.data.insert(at, name.clone())
            } else {
                l.missing.insert(at, name.clone())
            };
            at = at.wrapping_add((*size).max(16)).next_multiple_of(16);
        }
        if at > first {
            l.image.sections.push(Section { name: "outside".into(), va: first, size: at - first, offset: 0, raw: 0, code: false, writable: true });
        }
        for p in self.publics {
            let Some(a) = placed.get(&p.segment).map(|b| b.wrapping_add(p.at)) else { continue };
            if l.image.is_code(a) {
                l.functions.push(Named { at: a, size: 0, name: p.name, local: p.local, shared: false });
            } else {
                l.data.entry(a).or_insert(p.name);
            }
        }
        l.functions.sort_by_key(|f| (f.at, f.local));
        l.functions.dedup_by_key(|f| f.at);
        for x in self.fixups {
            let Some(at) = placed.get(&x.segment).map(|b| b.wrapping_add(x.at)) else { continue };
            let name = |t: Target| if let Target::Outside(k) = t { self.outside.get(k).map(|o| o.0.as_str()) } else { None };
            // Tells the linker which instructions do fractions, and nothing about places.
            if short && name(x.target).is_some_and(crate::short::marks) {
                continue;
            }
            let form = match (x.location, x.relative) {
                (1 | 5 | 3, false) if short => Form::Whole(2),
                (2, false) if short => Form::Segment,
                (9 | 13, false) => Form::Whole(4),
                (9 | 13, true) => Form::Far(4, 4),
                (1 | 5, true) => Form::Far(2, 2),
                (0, true) => Form::Far(1, 1),
                (k, _) => {
                    *l.unknown.entry(u32::from(k)).or_default() += 1;
                    continue;
                }
            };
            let (symbol, name) = match x.target {
                Target::Outside(k) => (outside.get(k).copied(), self.outside.get(k).map(|o| o.0.clone())),
                Target::Segment(k) => (placed.get(&k).copied(), None),
                Target::Group(k) => (self.groups.get(k).and_then(|g| g.iter().find_map(|s| placed.get(s))).copied(), None),
            };
            let Some(symbol) = symbol else { continue };
            let start = l.image.section(at).map(|s| (s.offset + at - s.va) as usize).ok_or("a relocation outside its segment")?;
            let held = form.held(ORDER, &l.image.data, start).ok_or("a relocation outside its segment")?;
            let fix = Fix { at, form, kind: u32::from(x.location), name, symbol, add: held.wrapping_add(i64::from(x.add as i32)), slot: false };
            if x.location == 3 {
                l.fixes.insert(at + 2, Fix { at: at + 2, form: Form::Segment, add: 0, ..fix.clone() });
            }
            if short && form != Form::Segment {
                l.image.near.insert(at, fix.to());
            }
            l.fixes.insert(at, fix);
        }
        if short {
            crate::short::unnamed(&mut l);
        }
        laid::fill(&mut l, ORDER, at.next_multiple_of(0x1000))?;
        Ok(l)
    }
}

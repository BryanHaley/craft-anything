//! Linker maps a build wrote beside its program: where each function went, how big it is, which
//! object (unit) it came from, and, for Delphi, the source line at each address. Reads the three
//! shapes in common use: GNU ld's (`-Map`, also written by Free Pascal and MinGW), Delphi's
//! (`-GD`: segments, publics and line numbers) and MSVC's (`/MAP`). Pure: text in, entries out.
//! Places are kept as the map gives them (an address, or a segment and offset) and turned into
//! addresses with the program's sections; lines it can't read are skipped, never guessed at.

use serde::Serialize;

/// Where a map puts something: an address, or (Delphi, MSVC) a 1-based segment and an offset in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Place {
    Address(u64),
    Segment(u16, u64),
}

impl Place {
    /// The address, given each segment's start (segment 1 is `segments[0]`).
    pub fn resolve(self, segments: &[u64]) -> Option<u64> {
        match self {
            Place::Address(a) => Some(a),
            Place::Segment(s, off) => segments.get(usize::from(s).checked_sub(1)?).and_then(|b| b.checked_add(off)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MapFunction {
    pub name: String,
    pub place: Place,
    /// From the input section or unit it fills, or the next name after it; none when the map
    /// doesn't bound it.
    pub size: Option<u64>,
    /// The object file or unit it came from (`system.o`, `SysInit`, `libc.a(printf.o)`).
    pub object: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MapLine {
    pub file: String,
    pub line: u32,
    pub place: Place,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct LinkerMap {
    /// "GNU ld", "Delphi" or "MSVC".
    pub format: &'static str,
    pub functions: Vec<MapFunction>,
    pub lines: Vec<MapLine>,
    pub entry: Option<Place>,
    /// The base the program was linked for, when the map says (MSVC's preferred load address).
    pub base: Option<u64>,
}

/// Most functions, and most line records, read from one map.
pub const MAX_ENTRIES: usize = 1_000_000;

fn hex(s: &str) -> Option<u64> {
    let s = s.trim();
    let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    let s = s.strip_suffix('H').or_else(|| s.strip_suffix('h')).unwrap_or(s);
    if s.is_empty() || s.len() > 16 {
        return None;
    }
    u64::from_str_radix(s, 16).ok()
}

/// `0001:0000298C`.
fn seg_off(s: &str) -> Option<Place> {
    let (seg, off) = s.split_once(':')?;
    if seg.len() > 4 || seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(Place::Segment(u16::from_str_radix(seg, 16).ok()?, hex(off)?))
}

/// The map's shape, from its first lines; `None` for text that is none of them.
fn shape(text: &str) -> Option<&'static str> {
    if text.contains("Linker script and memory map") || text.contains("Memory Configuration") {
        return Some("GNU ld");
    }
    if text.contains("Preferred load address is") {
        return Some("MSVC");
    }
    if text.contains("Detailed map of segments") || text.contains("Publics by Value") {
        return Some("Delphi");
    }
    None
}

/// Reads a linker map. `None` when the text isn't a map of a shape this reader knows.
pub fn parse(text: &str) -> Option<LinkerMap> {
    let format = shape(text)?;
    let mut map = match format {
        "GNU ld" => gnu(text),
        "MSVC" => msvc(text),
        _ => delphi(text),
    };
    map.format = format;
    Some(map)
}

/// Fills in sizes left open from the next function in the same segment.
fn bound_by_next(functions: &mut [MapFunction]) {
    let key = |p: Place| match p {
        Place::Address(a) => (0u32, a),
        Place::Segment(s, o) => (u32::from(s) + 1, o),
    };
    let mut order: Vec<usize> = (0..functions.len()).collect();
    order.sort_by_key(|&i| key(functions[i].place));
    for w in order.windows(2) {
        let (a, b) = (key(functions[w[0]].place), key(functions[w[1]].place));
        if functions[w[0]].size.is_none() && a.0 == b.0 && b.1 > a.1 {
            functions[w[0]].size = Some(b.1 - a.1);
        }
    }
}

/// GNU ld: after "Linker script and memory map", output sections at column 0, input sections at
/// column 1 (` .text.name  0xADDR  0xSIZE  object`, the address part on the next line when the
/// name is long) and symbols deeper (`  0xADDR  name`). Functions are the symbols in executable
/// output sections; each is bounded by its input section's end or the next symbol in it.
fn gnu(text: &str) -> LinkerMap {
    let mut out = LinkerMap::default();
    let body = text.split_once("Linker script and memory map").map_or(text, |(_, b)| b);
    let mut code = false;
    // The current input section: start, end, object, and the functions in it so far.
    let mut input: Option<(u64, u64, String)> = None;
    let mut first_in_input = 0usize;
    let mut pending_name = false;
    let close = |out: &mut LinkerMap, first: usize, end: u64| {
        let n = out.functions.len();
        for i in first..n {
            let at = match out.functions[i].place {
                Place::Address(a) => a,
                Place::Segment(..) => continue,
            };
            let next = out.functions[i + 1..n].iter().filter_map(|f| if let Place::Address(b) = f.place { (b > at).then_some(b) } else { None }).min();
            let stop = next.unwrap_or(end);
            if stop > at {
                out.functions[i].size = Some(stop - at);
            }
        }
    };
    for line in body.lines() {
        if out.functions.len() >= MAX_ENTRIES {
            break;
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        if words.is_empty() {
            continue;
        }
        if !line.starts_with(' ') {
            // An output section (`.text  0x00401000  0x7350`), or something else at column 0.
            if let Some((_, end, _)) = input.take() {
                close(&mut out, first_in_input, end);
            }
            let name = words[0];
            code = name == ".text" || name.starts_with(".text.") || name == ".init" || name == ".fini" || name == "CODE";
            pending_name = false;
            continue;
        }
        let deep = line.starts_with("  ");
        if !deep {
            // An input section, its address and size on this line or the next.
            if let Some((_, end, _)) = input.take() {
                close(&mut out, first_in_input, end);
            }
            if let (Some(a), Some(s)) = (words.get(1).and_then(|w| w.starts_with("0x").then(|| hex(w)).flatten()), words.get(2).and_then(|w| hex(w))) {
                input = Some((a, a.saturating_add(s), words[3..].join(" ")));
                first_in_input = out.functions.len();
                pending_name = false;
            } else {
                pending_name = words.len() == 1;
            }
            continue;
        }
        // Deeper: the address part of a long input section's line, or a symbol.
        let Some(addr) = words.first().filter(|w| w.starts_with("0x")).and_then(|w| hex(w)) else { continue };
        if pending_name {
            pending_name = false;
            if let Some(size) = words.get(1).filter(|w| w.starts_with("0x")).and_then(|w| hex(w)) {
                if let Some((_, end, _)) = input.take() {
                    close(&mut out, first_in_input, end);
                }
                input = Some((addr, addr.saturating_add(size), words[2..].join(" ")));
                first_in_input = out.functions.len();
                continue;
            }
        }
        // A symbol: exactly an address and a name (assignments and PROVIDE lines have more).
        if words.len() != 2 || !code {
            continue;
        }
        let Some((start, end, object)) = input.as_ref() else { continue };
        if addr < *start || addr >= *end {
            continue;
        }
        out.functions.push(MapFunction {
            name: words[1].to_string(),
            place: Place::Address(addr),
            size: None,
            object: Some(object.clone()).filter(|o| !o.is_empty() && o != "*Internal*" && o != "*fill*"),
        });
    }
    if let Some((_, end, _)) = input.take() {
        close(&mut out, first_in_input, end);
    }
    // Two names at one place (`PASCALMAIN` and `_main`): each is listed, the first bounded.
    out.entry = body.lines().find_map(|l| l.trim().strip_prefix("Entry point").and_then(|r| r.split_whitespace().find_map(hex)).map(Place::Address));
    out
}

/// Delphi: a segment table (`0001:00000000 000029E8H .text  CODE`), then units' places
/// (`0001:00002924 000000C4 C=CODE ... M=hello`), publics by value (`0001:00002924  Name`), line
/// numbers per unit and the entry point. Functions are the publics in code segments.
fn delphi(text: &str) -> LinkerMap {
    let mut out = LinkerMap::default();
    let mut code_segments: Vec<u16> = Vec::new();
    let mut units: Vec<(u16, u64, u64, String)> = Vec::new();
    #[derive(PartialEq)]
    enum Part {
        Head,
        Detailed,
        ByName,
        ByValue,
        Lines,
        Other,
    }
    let mut part = Part::Head;
    let mut line_file = String::new();
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("Detailed map of segments") {
            part = Part::Detailed;
            continue;
        }
        if t.ends_with("Publics by Name") {
            part = Part::ByName;
            continue;
        }
        if t.ends_with("Publics by Value") {
            part = Part::ByValue;
            continue;
        }
        if let Some(rest) = t.strip_prefix("Line numbers for ") {
            part = Part::Lines;
            // `hello(hello.dpr) segment .text`
            line_file = rest.split_once('(').and_then(|(_, r)| r.split_once(')')).map_or_else(|| rest.to_string(), |(f, _)| f.to_string());
            continue;
        }
        if t.starts_with("Bound resource files") {
            part = Part::Other;
            continue;
        }
        if let Some(rest) = t.strip_prefix("Program entry point at") {
            out.entry = seg_off(rest.trim());
            continue;
        }
        let words: Vec<&str> = t.split_whitespace().collect();
        match part {
            Part::Head => {
                // `0001:00000000 000029E8H .text  CODE`
                if words.len() >= 4
                    && words[3] == "CODE"
                    && let Some(Place::Segment(s, _)) = seg_off(words[0])
                {
                    code_segments.push(s);
                }
            }
            Part::Detailed => {
                if let (Some(Place::Segment(s, off)), Some(len)) = (words.first().and_then(|w| seg_off(w)), words.get(1).and_then(|w| hex(w)))
                    && words.contains(&"C=CODE")
                    && let Some(unit) = words.iter().find_map(|w| w.strip_prefix("M="))
                {
                    units.push((s, off, off.saturating_add(len), unit.to_string()));
                }
            }
            Part::ByValue => {
                if out.functions.len() >= MAX_ENTRIES || words.len() < 2 {
                    continue;
                }
                let Some(Place::Segment(s, off)) = seg_off(words[0]) else { continue };
                if !code_segments.contains(&s) {
                    continue;
                }
                let object = units.iter().find(|u| u.0 == s && off >= u.1 && off < u.2);
                out.functions.push(MapFunction { name: words[1..].join(" "), place: Place::Segment(s, off), size: None, object: object.map(|u| u.3.clone()) });
            }
            Part::Lines => {
                // Pairs: `5 0001:00002924     6 0001:00002925 …`
                for pair in words.chunks(2) {
                    if out.lines.len() >= MAX_ENTRIES {
                        break;
                    }
                    if let [n, at] = pair
                        && let (Ok(n), Some(place)) = (n.parse::<u32>(), seg_off(at))
                    {
                        out.lines.push(MapLine { file: line_file.clone(), line: n, place });
                    }
                }
            }
            Part::ByName | Part::Other => {}
        }
    }
    bound_by_next(&mut out.functions);
    // The last function in a unit ends where the unit does.
    for f in &mut out.functions {
        if let Place::Segment(s, off) = f.place
            && let Some(u) = units.iter().find(|u| u.0 == s && off >= u.1 && off < u.2)
        {
            let to_end = u.2 - off;
            f.size = Some(f.size.map_or(to_end, |n| n.min(to_end)));
        }
    }
    out
}

/// MSVC: `Preferred load address is 00400000`, then publics by value
/// (`0001:00000000  _main  00401000 f  main.obj`), whose `Rva+Base` is the address and whose
/// `f` marks a function, and the entry point.
fn msvc(text: &str) -> LinkerMap {
    let mut out = LinkerMap::default();
    let mut in_publics = false;
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("Preferred load address is") {
            out.base = hex(rest);
            continue;
        }
        if let Some(rest) = t.strip_prefix("entry point at") {
            out.entry = seg_off(rest.trim());
            continue;
        }
        if t.contains("Publics by Value") {
            in_publics = true;
            continue;
        }
        if t.starts_with("Static symbols") {
            in_publics = true;
            continue;
        }
        if !in_publics || out.functions.len() >= MAX_ENTRIES {
            continue;
        }
        let words: Vec<&str> = t.split_whitespace().collect();
        // `0001:00000000  _main  00401000 f  main.obj`; the `f` and the object may be absent.
        if words.len() < 3 || seg_off(words[0]).is_none() {
            continue;
        }
        let Some(addr) = hex(words[2]) else { continue };
        if words.get(3) != Some(&"f") {
            continue;
        }
        out.functions.push(MapFunction {
            name: words[1].to_string(),
            place: Place::Address(addr),
            size: None,
            object: (words.len() > 4).then(|| words[4..].join(" ")),
        });
    }
    bound_by_next(&mut out.functions);
    out
}

#[cfg(test)]
#[path = "linker_map_tests.rs"]
mod tests;

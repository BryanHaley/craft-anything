//! Symbol maps a person brings: names for addresses in a program we have no symbols for (a ROM,
//! a System file). Reads Apple's MPW ROM maps (`ROM.List`: a `seg`/`loc` header, then
//! `Name  Main  $75,$1F8  #`, where the address is the segment's location plus the offset) and
//! the plain lists other tools write: `name 0xADDRESS [f|l]`, `ADDRESS name`, `nm` output
//! (`00401000 T main`) and CSV (`address,name`, a header line is skipped). Pure: text in, entries
//! out; lines it can't read are counted with the first few quoted, never guessed at.

/// Whether a map says a name is code or data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Function,
    Data,
    /// The map doesn't say (Apple's ROM maps mark entries `E` or `#` without saying what either means).
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub addr: u64,
    pub name: String,
    pub kind: Kind,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SymbolMap {
    pub entries: Vec<Entry>,
    /// Where the map says its code sits (an MPW map's `loc` for its main segment), when it says.
    pub base: Option<u64>,
    /// "MPW ROM map" or "address list".
    pub format: &'static str,
    /// Lines that held something but no address and name, and the first few of them.
    pub skipped: usize,
    pub skipped_examples: Vec<String>,
}

/// The most entries a map gives (a ROM map has a few thousand).
pub const MAX_ENTRIES: usize = 200_000;

fn hex(s: &str) -> Option<u64> {
    let s = s.trim();
    let digits = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).or_else(|| s.strip_prefix('$')).unwrap_or(s);
    if digits.is_empty() || digits.len() > 16 {
        return None;
    }
    u64::from_str_radix(digits, 16).ok()
}

/// An address token: `0x…`, `$…`, or bare hex digits with at least one digit 0-9 (so a name like
/// `FACE` isn't read as one).
fn address(t: &str) -> Option<u64> {
    let marked = t.starts_with("0x") || t.starts_with("0X") || t.starts_with('$');
    if marked || (t.len() >= 2 && t.bytes().all(|b| b.is_ascii_hexdigit()) && t.bytes().any(|b| b.is_ascii_digit())) { hex(t) } else { None }
}

fn identifier(t: &str) -> bool {
    let mut cs = t.chars();
    cs.next().is_some_and(|c| c.is_ascii_alphabetic() || "_.?@$".contains(c))
        && t.len() >= 2
        && t.chars().all(|c| c.is_ascii_alphanumeric() || "_.?@$:<>~".contains(c))
}

fn note(map: &mut SymbolMap, line: &str) {
    map.skipped += 1;
    if map.skipped_examples.len() < 5 {
        map.skipped_examples.push(line.chars().take(120).collect());
    }
}

/// Read a symbol map.
pub fn parse(text: &str) -> SymbolMap {
    let keyword = |l: &str, k: &str| l.get(..4).is_some_and(|w| w.eq_ignore_ascii_case(k));
    let mpw = lines(text).any(|l| keyword(l, "seg ")) && lines(text).any(|l| keyword(l, "loc "));
    if mpw { parse_mpw(text) } else { parse_list(text) }
}

/// Lines split on `\r` too: MPW wrote classic Mac line ends.
fn lines(text: &str) -> impl Iterator<Item = &str> {
    text.split(['\n', '\r']).map(str::trim).filter(|l| !l.is_empty())
}

fn parse_mpw(text: &str) -> SymbolMap {
    let mut map = SymbolMap { format: "MPW ROM map", ..SymbolMap::default() };
    // Each segment's name, id and location, from `seg <name> <id>` then `loc <hex>` (a segment
    // with no `loc` line starts at 0: its names are offsets from its start).
    let mut segs: Vec<(String, String, u64)> = Vec::new();
    for line in lines(text) {
        let words: Vec<&str> = line.split_whitespace().collect();
        // `seg`, `loc` and `size` come in either case (`Seg Main 75`).
        let keyword = words.first().map(|w| w.to_ascii_lowercase()).unwrap_or_default();
        // An entry is `Name Segment $id,$offset [flag]`; a long name pushes the segment column out
        // (`RegisteredComponentPointerToComponentID $75,$4A944 E`), and the id says which it is.
        let place_at = words.iter().position(|w| w.contains(','));
        match (keyword.as_str(), words.as_slice()) {
            ("seg", [_, name, rest @ ..]) => segs.push(((*name).to_string(), rest.first().map(|s| s.to_string()).unwrap_or_default(), 0)),
            ("loc", [_, at]) => {
                if let (Some(seg), Some(a)) = (segs.last_mut(), hex(at)) {
                    seg.2 = a;
                    if seg.0 == "Main" || map.base.is_none() && seg.0 != "RAM" {
                        map.base = Some(a);
                    }
                }
            }
            ("size", _) => {}
            (_, [name, ..]) if identifier(name) && matches!(place_at, Some(1 | 2)) => {
                let place = place_at.and_then(|k| words.get(k)).copied().unwrap_or_default();
                let (id, off) = place.split_once(',').unwrap_or_default();
                let seg = match place_at {
                    Some(2) => words.get(1).and_then(|s| segs.iter().rev().find(|g| g.0 == *s)),
                    _ => segs.iter().rev().find(|g| g.1.eq_ignore_ascii_case(id.trim_start_matches('$'))),
                };
                let (Some(seg), Some(off)) = (seg, hex(off)) else {
                    note(&mut map, line);
                    continue;
                };
                // RAM names (`RAMStart`) describe the machine, not the code.
                if seg.0 != "RAM" && map.entries.len() < MAX_ENTRIES {
                    map.entries.push(Entry { addr: seg.2.saturating_add(off), name: (*name).to_string(), kind: Kind::Unknown });
                }
            }
            _ => note(&mut map, line),
        }
    }
    map
}

fn parse_list(text: &str) -> SymbolMap {
    let mut map = SymbolMap { format: "address list", ..SymbolMap::default() };
    for line in lines(text) {
        if line.starts_with('#') || line.starts_with("//") || line.starts_with(';') {
            continue;
        }
        let words: Vec<&str> = line.split(|c: char| c.is_whitespace() || c == ',' || c == ';').filter(|w| !w.is_empty()).collect();
        let at = words.iter().position(|w| address(w).is_some());
        let name = words.iter().enumerate().find(|(i, w)| Some(*i) != at && identifier(w) && address(w).is_none());
        let (Some(at), Some((_, name))) = (at, name) else {
            // A CSV header (`address,name`) holds no address; anything else is worth a mention.
            if !(words.len() <= 3 && words.iter().all(|w| identifier(w))) {
                note(&mut map, line);
            }
            continue;
        };
        let kind = match words.iter().filter(|w| w.len() == 1).copied().next() {
            Some("f" | "F" | "T" | "t") => Kind::Function,
            Some("l" | "D" | "d" | "B" | "b" | "R" | "r") => Kind::Data,
            _ => Kind::Unknown,
        };
        if map.entries.len() < MAX_ENTRIES
            && let Some(addr) = words.get(at).and_then(|w| address(w))
        {
            map.entries.push(Entry { addr, name: (*name).to_string(), kind });
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_mpw_rom_map_adds_each_offset_to_its_segment() {
        let text = " Seg RAM FD\r Loc 0\rRAMStart\t\tRAM\tFD,0\r size RAM FFFFF\r\r seg Main 75\r loc 400000\rTrap0_53\t\tMain\t$75,$1F8\t\t#\rStartBoot\tMain\t$75,$74\tE\rInitSCC\tMain\t$75,$1128\r";
        let m = parse(text);
        assert_eq!((m.format, m.base), ("MPW ROM map", Some(0x400000)));
        let got: Vec<(u64, &str)> = m.entries.iter().map(|e| (e.addr, e.name.as_str())).collect();
        assert_eq!(got, [(0x4001f8, "Trap0_53"), (0x400074, "StartBoot"), (0x401128, "InitSCC")]);
        assert_eq!(m.skipped, 0, "{:?}", m.skipped_examples);
    }

    #[test]
    fn plain_lists_take_the_address_and_name_in_either_order() {
        let text =
            "address,name\n0x400074,StartBoot\nMYROM 0x0 l\nINITSCC 0x1128 f\n00401000 T main\n$1F8 Trap0_53\n# a comment\nnothing here at all\nCAFE BABE\n";
        let m = parse(text);
        let got: Vec<(u64, &str, Kind)> = m.entries.iter().map(|e| (e.addr, e.name.as_str(), e.kind)).collect();
        assert_eq!(
            got,
            [
                (0x400074, "StartBoot", Kind::Unknown),
                (0, "MYROM", Kind::Data),
                (0x1128, "INITSCC", Kind::Function),
                (0x401000, "main", Kind::Function),
                (0x1f8, "Trap0_53", Kind::Unknown),
            ]
        );
        assert_eq!(m.base, None);
        // "CAFE BABE" has no address with a digit, so it's two names and no address: skipped
        // quietly like a header; a sentence is mentioned.
        assert_eq!((m.skipped, m.skipped_examples.as_slice()), (1, ["nothing here at all".to_string()].as_slice()));
    }

    /// Every map in a folder reads with nothing skipped: set `CRAFT_ANYTHING_SYMBOL_MAPS` to a
    /// folder of MPW `ROM.List` files (or other maps).
    #[test]
    #[ignore = "needs a folder of real symbol maps"]
    fn live_read_symbol_maps() {
        let dir = std::env::var("CRAFT_ANYTHING_SYMBOL_MAPS").expect("CRAFT_ANYTHING_SYMBOL_MAPS");
        let mut total = 0;
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let bytes = std::fs::read(e.path()).unwrap();
            let m = parse(&String::from_utf8_lossy(&bytes));
            println!("{:?}: {} {} entries, base {:x?}, {} skipped {:?}", e.file_name(), m.format, m.entries.len(), m.base, m.skipped, m.skipped_examples);
            assert!(!m.entries.is_empty() && m.skipped == 0, "{:?}", e.file_name());
            total += m.entries.len();
        }
        println!("{total} names");
    }

    #[test]
    fn hostile_maps_are_read_without_a_panic() {
        for text in ["", "\r\r\r", " seg", " loc zz", "x $75,", "$ 0x", "0xffffffffffffffffff name", " seg Main 1\r loc ffffffffffffffff\rN Main $1,$ffffffff"]
        {
            let _ = parse(text);
        }
        let big = "ab 0x1\n".repeat(MAX_ENTRIES + 5);
        assert_eq!(parse(&big).entries.len(), MAX_ENTRIES);
    }
}

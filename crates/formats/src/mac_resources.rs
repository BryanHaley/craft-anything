//! Classic Mac OS resource forks: the resources a file keeps (`CODE`, `MENU`, `STR#`, `ICN#`…),
//! each with its type, id, name, attributes and data. A 68k application's code is its `CODE`
//! resources: `CODE` 0 is the jump table, and each other one a segment of code with a short
//! header in front ([`code_segments`]). Bounds-checked throughout: a damaged fork gives an error
//! or fewer resources, never a panic.

use crate::FormatError;

/// One resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resource {
    /// The four-character type (`CODE`), as text (Mac Roman bytes outside ASCII become `?`).
    pub kind: String,
    pub id: i16,
    pub name: Option<String>,
    pub attributes: u8,
    /// Where its data starts in the fork, after the four-byte length.
    pub offset: usize,
    pub len: usize,
}

/// The resources a fork holds, at most this many (a real fork has hundreds at most).
const MAX_RESOURCES: usize = 20_000;

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes([*b.get(at)?, *b.get(at + 1)?, *b.get(at + 2)?, *b.get(at + 3)?]))
}

fn text4(b: &[u8]) -> String {
    b.iter().map(|&c| if c.is_ascii_graphic() || c == b' ' { c as char } else { '?' }).collect()
}

/// Parse a resource fork (the fork itself: a file's `..namedfork/rsrc`, a `.rsrc` file, or the
/// fork taken from a disk image or archive).
pub fn parse(fork: &[u8]) -> Result<Vec<Resource>, FormatError> {
    let bad = |why: &str| FormatError::Malformed(format!("resource fork: {why}"));
    let data_off = u32_at(fork, 0).ok_or_else(|| bad("too short for its header"))? as usize;
    let map_off = u32_at(fork, 4).ok_or_else(|| bad("too short for its header"))? as usize;
    let data_len = u32_at(fork, 8).ok_or_else(|| bad("too short for its header"))? as usize;
    let map_len = u32_at(fork, 12).ok_or_else(|| bad("too short for its header"))? as usize;
    if map_off.checked_add(map_len).is_none_or(|e| e > fork.len()) || data_off.checked_add(data_len).is_none_or(|e| e > fork.len()) {
        return Err(bad("its map or data run past the end"));
    }
    let map = fork.get(map_off..map_off + map_len).ok_or_else(|| bad("no map"))?;
    let types_off = usize::from(u16_at(map, 24).ok_or_else(|| bad("map too short"))?);
    let names_off = usize::from(u16_at(map, 26).ok_or_else(|| bad("map too short"))?);
    let type_count = usize::from(u16_at(map, types_off).ok_or_else(|| bad("no type list"))?.wrapping_add(1));
    let mut out = Vec::new();
    for t in 0..type_count {
        let at = types_off + 2 + t * 8;
        let Some(kind) = map.get(at..at + 4) else { break };
        let (Some(count), Some(refs)) = (u16_at(map, at + 4), u16_at(map, at + 6)) else { break };
        for r in 0..=usize::from(count) {
            if out.len() >= MAX_RESOURCES {
                return Ok(out);
            }
            let e = types_off + usize::from(refs) + r * 12;
            let (Some(id), Some(name_at), Some(attr_off)) = (u16_at(map, e), u16_at(map, e + 2), u32_at(map, e + 4)) else { break };
            let attributes = (attr_off >> 24) as u8;
            let rel = (attr_off & 0x00ff_ffff) as usize;
            let Some(len_at) = data_off.checked_add(rel) else { continue };
            let Some(len) = u32_at(fork, len_at).map(|l| l as usize) else { continue };
            let offset = len_at + 4;
            if offset.checked_add(len).is_none_or(|end| end > fork.len()) {
                continue;
            }
            let name = (name_at != 0xffff)
                .then(|| {
                    let n = names_off + usize::from(name_at);
                    let l = usize::from(*map.get(n)?);
                    map.get(n + 1..n + 1 + l).map(|s| s.iter().map(|&c| if c.is_ascii() { c as char } else { '?' }).collect())
                })
                .flatten();
            out.push(Resource { kind: text4(kind), id: id as i16, name, attributes, offset, len });
        }
    }
    Ok(out)
}

/// A resource's bytes.
pub fn data<'a>(fork: &'a [u8], r: &Resource) -> &'a [u8] {
    fork.get(r.offset..r.offset.saturating_add(r.len)).unwrap_or_default()
}

/// One `CODE` segment's code: its id, and where its instructions start and end in the fork.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeSegment {
    pub id: i16,
    pub name: Option<String>,
    /// The code, after the segment's header (4 bytes; 40 for a "far" segment, whose first word is
    /// 0xFFFF).
    pub code_offset: usize,
    pub code_len: usize,
    /// For a near segment: the offset of its first entry in the jump table, and how many it has.
    pub jump_table: Option<(u16, u16)>,
}

/// The signature at the start of a compressed resource's data (System 7 compresses the Finder's
/// and the System's code this way); its bytes aren't instructions until they're expanded.
pub const COMPRESSED: [u8; 4] = [0xa8, 0x9f, 0x65, 0x72];

/// Whether a resource's data is compressed.
pub fn is_compressed(fork: &[u8], r: &Resource) -> bool {
    data(fork, r).starts_with(&COMPRESSED)
}

/// The code segments of a 68k application (`CODE` 1 and up; `CODE` 0 is the jump table, not
/// code). The segment with the lowest id holds the entry point at its start. Compressed segments
/// are left out ([`compressed_code`] counts them): their bytes aren't code.
pub fn code_segments(fork: &[u8], resources: &[Resource]) -> Vec<CodeSegment> {
    let mut out: Vec<CodeSegment> = resources
        .iter()
        .filter(|r| r.kind == "CODE" && r.id > 0 && !is_compressed(fork, r))
        .filter_map(|r| {
            let d = data(fork, r);
            let first = u16_at(d, 0)?;
            let (header, jt) = if first == 0xffff { (40usize, None) } else { (4, Some((first, u16_at(d, 2)?))) };
            (d.len() > header).then(|| CodeSegment {
                id: r.id,
                name: r.name.clone(),
                code_offset: r.offset + header,
                code_len: d.len() - header,
                jump_table: jt,
            })
        })
        .collect();
    out.sort_by_key(|s| s.id);
    out
}

/// How many `CODE` segments are compressed (and so not in [`code_segments`]).
pub fn compressed_code(fork: &[u8], resources: &[Resource]) -> usize {
    resources.iter().filter(|r| r.kind == "CODE" && r.id > 0 && is_compressed(fork, r)).count()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fork with two resources of one type and one of another, built the way the Resource
    /// Manager lays one out.
    fn fork() -> Vec<u8> {
        let datas: [&[u8]; 3] = [&[0, 0, 0, 1, 0x4e, 0x75], &[0xff, 0xff, 0, 0], b"hello"];
        let mut data = Vec::new();
        let mut offs = Vec::new();
        for d in datas {
            offs.push(data.len() as u32);
            data.extend_from_slice(&(d.len() as u32).to_be_bytes());
            data.extend_from_slice(d);
        }
        // Map: 16 reserved + handle(4) + file ref(2) + attrs(2) + type list off(2) + name list off(2).
        let mut map = vec![0u8; 28];
        let types_off = 28u16;
        let mut types = Vec::new();
        types.extend_from_slice(&1u16.to_be_bytes()); // two types, minus one
        let refs_base = 2 + 2 * 8;
        types.extend_from_slice(b"CODE");
        types.extend_from_slice(&1u16.to_be_bytes()); // two resources, minus one
        types.extend_from_slice(&(refs_base as u16).to_be_bytes());
        types.extend_from_slice(b"STR ");
        types.extend_from_slice(&0u16.to_be_bytes());
        types.extend_from_slice(&((refs_base + 24) as u16).to_be_bytes());
        let entry = |id: i16, name: u16, off: u32| {
            let mut e = Vec::new();
            e.extend_from_slice(&id.to_be_bytes());
            e.extend_from_slice(&name.to_be_bytes());
            e.extend_from_slice(&off.to_be_bytes());
            e.extend_from_slice(&[0; 4]);
            e
        };
        types.extend(entry(1, 0, offs[0]));
        types.extend(entry(2, 0xffff, offs[1]));
        types.extend(entry(128, 0xffff, offs[2]));
        let names_off = types_off + types.len() as u16;
        map[24..26].copy_from_slice(&types_off.to_be_bytes());
        map[26..28].copy_from_slice(&names_off.to_be_bytes());
        map.extend(types);
        map.extend([4, b'M', b'a', b'i', b'n']);
        let data_off = 256u32;
        let map_off = data_off + data.len() as u32;
        let mut f = vec![0u8; 256];
        f[0..4].copy_from_slice(&data_off.to_be_bytes());
        f[4..8].copy_from_slice(&map_off.to_be_bytes());
        f[8..12].copy_from_slice(&(data.len() as u32).to_be_bytes());
        f[12..16].copy_from_slice(&(map.len() as u32).to_be_bytes());
        f.extend(data);
        f.extend(map);
        f
    }

    #[test]
    fn a_fork_lists_its_resources_and_code_segments() {
        let f = fork();
        let rs = parse(&f).unwrap();
        assert_eq!(rs.len(), 3);
        assert_eq!((rs[0].kind.as_str(), rs[0].id, rs[0].name.as_deref()), ("CODE", 1, Some("Main")));
        assert_eq!(data(&f, &rs[2]), b"hello");
        let segs = code_segments(&f, &rs);
        // CODE 2 is a far segment whose header leaves no code.
        assert_eq!(segs.len(), 1);
        assert_eq!(&f[segs[0].code_offset..segs[0].code_offset + segs[0].code_len], &[0x4e, 0x75]);
        assert_eq!(segs[0].jump_table, Some((0, 1)));
    }

    #[test]
    fn a_damaged_fork_is_an_error_or_fewer_resources_never_a_panic() {
        let f = fork();
        assert!(parse(&f[..10]).is_err());
        for cut in (0..f.len()).step_by(7) {
            let mut g = f.clone();
            g.truncate(cut);
            let _ = parse(&g);
        }
        let mut g = f.clone();
        for i in (0..g.len()).step_by(3) {
            g[i] ^= 0xa5;
            let _ = parse(&g).map(|rs| code_segments(&g, &rs));
        }
    }
}

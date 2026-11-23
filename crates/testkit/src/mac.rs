//! Classic Mac resource forks, laid out as the Resource Manager writes them.

/// A resource fork holding `resources` (type, id, data), grouped by type in the order given.
pub fn resource_fork(resources: &[(&[u8; 4], i16, &[u8])]) -> Vec<u8> {
    let mut data = Vec::new();
    let mut offsets = Vec::new();
    for (_, _, d) in resources {
        offsets.push(data.len() as u32);
        data.extend_from_slice(&(d.len() as u32).to_be_bytes());
        data.extend_from_slice(d);
    }
    let mut kinds: Vec<&[u8; 4]> = Vec::new();
    for (k, _, _) in resources {
        if !kinds.contains(k) {
            kinds.push(k);
        }
    }
    // The map: 16 reserved bytes, handle, file ref, attributes, then the type list and name list.
    let types_off = 28u16;
    let refs_start = 2 + 8 * kinds.len();
    let mut types = Vec::new();
    types.extend_from_slice(&((kinds.len() as u16).wrapping_sub(1)).to_be_bytes());
    let mut refs = Vec::new();
    for k in &kinds {
        let these: Vec<usize> = (0..resources.len()).filter(|i| resources[*i].0 == *k).collect();
        types.extend_from_slice(*k);
        types.extend_from_slice(&((these.len() as u16) - 1).to_be_bytes());
        types.extend_from_slice(&((refs_start + refs.len()) as u16).to_be_bytes());
        for i in these {
            refs.extend_from_slice(&resources[i].1.to_be_bytes());
            refs.extend_from_slice(&0xffffu16.to_be_bytes());
            refs.extend_from_slice(&offsets[i].to_be_bytes());
            refs.extend_from_slice(&[0; 4]);
        }
    }
    types.extend(refs);
    let mut map = vec![0u8; 28];
    map[24..26].copy_from_slice(&types_off.to_be_bytes());
    map[26..28].copy_from_slice(&(types_off + types.len() as u16).to_be_bytes());
    map.extend(types);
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

/// `data` as a compressed resource (System 7.5's `dcmp` 3), written as runs of literal bytes only:
/// valid for the decompressor, though it doesn't make anything smaller.
pub fn compressed(data: &[u8]) -> Vec<u8> {
    let mut bits: Vec<bool> = Vec::new();
    let mut put = |v: u32, n: u32| (0..n).rev().for_each(|i| bits.push(v >> i & 1 == 1));
    for chunk in data.chunks(63) {
        put(0, 2); // a copy length of 0: a run of literals follows
        let n = chunk.len() as u32;
        match n {
            1 => put(0, 1),
            2 | 3 => put(0b100 | (n - 2), 3),
            4..=7 => put((0b110 << 2) | (n - 4), 5),
            8..=15 => put((0b111 << 4) | (n - 8), 7),
            16..=31 => put((((0b111 << 4) | (8 + (n - 16) / 4)) << 2) | ((n - 16) % 4), 9),
            _ => put((((0b111 << 4) | (12 + (n - 32) / 8)) << 3) | ((n - 32) % 8), 10),
        }
        chunk.iter().for_each(|&c| put(u32::from(c), 8));
    }
    let mut out = vec![0xa8, 0x9f, 0x65, 0x72, 0, 18, 9, 1];
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(&[0, 3, 0, 0, 0, 0]);
    out.extend(bits.chunks(8).map(|b| b.iter().enumerate().fold(0u8, |a, (i, &x)| a | (u8::from(x) << (7 - i)))));
    out
}

/// [`mac_application`] with every CODE resource compressed, as System 7.5 keeps the Finder's.
pub fn compressed_mac_application() -> Vec<u8> {
    let parts: Vec<(i16, Vec<u8>)> = mac_code().into_iter().map(|(id, d)| (id, compressed(&d))).collect();
    let refs: Vec<(&[u8; 4], i16, &[u8])> = parts.iter().map(|(id, d)| (b"CODE", *id, d.as_slice())).collect();
    resource_fork(&refs)
}

/// A small classic Mac application: `CODE 0` is a jump table whose entry 0 is the program's start
/// (segment 1, offset 0) and entry 1 a routine (segment 2, offset 0); `CODE 1` calls entry 1 with
/// `jsr 42(a5)`, makes the `_InitGraf` trap and returns; `CODE 2` sets d0 and returns.
pub fn mac_application() -> Vec<u8> {
    let parts = mac_code();
    let refs: Vec<(&[u8; 4], i16, &[u8])> = parts.iter().map(|(id, d)| (b"CODE", *id, d.as_slice())).collect();
    resource_fork(&refs)
}

/// [`mac_application`]'s CODE resources, by id.
fn mac_code() -> Vec<(i16, Vec<u8>)> {
    // Jump table: above-A5 size, below-A5 size, table size, table offset (32), then the entries:
    // offset, `move.w #segment,-(sp)`, `_LoadSeg`.
    let mut jt = Vec::new();
    for v in [48u32, 0, 16, 32] {
        jt.extend_from_slice(&v.to_be_bytes());
    }
    jt.extend_from_slice(&[0x00, 0x00, 0x3f, 0x3c, 0x00, 0x01, 0xa9, 0xf0]);
    jt.extend_from_slice(&[0x00, 0x00, 0x3f, 0x3c, 0x00, 0x02, 0xa9, 0xf0]);
    let main: &[u8] = &[0x00, 0x00, 0x00, 0x02, 0x4e, 0xad, 0x00, 0x2a, 0xa8, 0x6e, 0x4e, 0x75];
    let routine: &[u8] = &[0x00, 0x00, 0x00, 0x01, 0x70, 0x01, 0x4e, 0x75];
    vec![(0, jt), (1, main.to_vec()), (2, routine.to_vec())]
}

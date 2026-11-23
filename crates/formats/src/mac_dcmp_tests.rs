use super::*;

/// Bits written most significant first, as the decompressor reads them.
#[derive(Default)]
struct Writer {
    out: Vec<u8>,
    acc: u64,
    n: u32,
}

impl Writer {
    fn put(&mut self, v: u32, bits: u32) {
        for i in (0..bits).rev() {
            self.acc = self.acc << 1 | u64::from(v >> i & 1);
            self.n += 1;
            if self.n == 8 {
                self.out.push(self.acc as u8);
                self.acc = 0;
                self.n = 0;
            }
        }
    }

    fn ones(&mut self, k: u32) {
        for _ in 0..k {
            self.put(1, 1);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.n > 0 {
            let pad = 8 - self.n;
            self.put(0, pad);
        }
        self.out
    }
}

fn put_length(w: &mut Writer, v: u32) {
    match v {
        0 | 1 => {
            w.put(0, 1);
            w.put(v, 1);
        }
        2 => w.put(0b100, 3),
        3 | 4 => {
            w.put(0b101, 3);
            w.put(v - 3, 1);
        }
        5 | 6 => {
            w.put(0b1100, 4);
            w.put(v - 5, 1);
        }
        7..=10 => {
            w.put(0b1101, 4);
            w.put(v - 7, 2);
        }
        11..=18 => {
            w.put(0b1110, 4);
            w.put(v - 0xb, 3);
        }
        19..=26 => {
            w.put(0b11110, 5);
            w.put(v - 0x13, 3);
        }
        _ => {
            let k = (5..=10).find(|&k| v < (1 << (k + 1)) - 5).unwrap();
            w.ones(k);
            if k < 10 {
                w.put(0, 1);
            }
            w.put(v - ((1 << k) - 5), k);
        }
    }
}

fn put_literals(w: &mut Writer, n: u32) {
    match n {
        1 => w.put(0, 1),
        2 => w.put(0b100, 3),
        3 => w.put(0b101, 3),
        4..=7 => {
            w.put(0b110, 3);
            w.put(n - 4, 2);
        }
        8..=15 => {
            w.put(0b111, 3);
            w.put(n - 8, 4);
        }
        16..=31 => {
            w.put(0b111, 3);
            w.put(8 + (n - 16) / 4, 4);
            w.put((n - 16) % 4, 2);
        }
        _ => {
            w.put(0b111, 3);
            w.put(12 + (n - 32) / 8, 4);
            w.put((n - 32) % 8, 3);
        }
    }
}

fn put_distance(w: &mut Writer, d: u32, written: usize) {
    let i = DISTANCE_CODES.iter().position(|&t| written <= t).unwrap_or(DISTANCE_CODES.len()) as u32;
    if d <= 1 << i {
        w.put(0, 1);
        if i > 0 {
            w.put(d - 1, i);
        }
    } else if d <= (1 << i) + (1 << (i + 2)) {
        w.put(0b10, 2);
        w.put(d - (1 << i) - 1, i + 2);
    } else {
        let base = (1u32 << i) + 1 + (1 << (i + 2));
        let mut k = 1;
        while k < i + 4 && written as u64 >= u64::from(far_limit(i, k, base)) {
            k += 1;
        }
        w.put(0b11, 2);
        w.put(d - base, k);
    }
}

/// A greedy compressor using the codes above, so streams can be made without Apple's data.
pub(crate) fn compress(input: &[u8]) -> Vec<u8> {
    let mut w = Writer::default();
    let mut pos = 0;
    let mut pending: Vec<u8> = Vec::new();
    let flush = |w: &mut Writer, pending: &mut Vec<u8>| {
        for chunk in pending.chunks(63) {
            put_length(w, 0);
            put_literals(w, chunk.len() as u32);
            for &c in chunk {
                w.put(u32::from(c), 8);
            }
        }
        let literal_next = pending.len().is_multiple_of(63);
        pending.clear();
        literal_next
    };
    let mut literal_next = true;
    let mut seen: std::collections::HashMap<[u8; 3], Vec<usize>> = std::collections::HashMap::new();
    while pos < input.len() {
        // The longest earlier match among the last few places its first three bytes were seen.
        let mut best = (0usize, 0usize);
        let key = input.get(pos..pos + 3).map(|k| [k[0], k[1], k[2]]);
        for &from in key.and_then(|k| seen.get(&k)).map(Vec::as_slice).unwrap_or_default().iter().rev() {
            let mut l = 0;
            while pos + l < input.len() && l < 1000 && input[from + l] == input[pos + l] {
                l += 1;
            }
            if l > best.0 {
                best = (l, pos - from);
            }
        }
        let step = if best.0 >= 3 { best.0 } else { 1 };
        for at in pos..pos + step {
            if let Some(k) = input.get(at..at + 3) {
                let list = seen.entry([k[0], k[1], k[2]]).or_default();
                list.push(at);
                if list.len() > 16 {
                    list.remove(0);
                }
            }
        }
        if best.0 >= 3 {
            if !pending.is_empty() {
                literal_next = flush(&mut w, &mut pending);
            }
            let len = best.0 as u32;
            put_length(&mut w, if literal_next { len - 2 } else { len - 3 });
            put_distance(&mut w, best.1 as u32, pos);
            literal_next = true;
            pos += best.0;
        } else {
            pending.push(input[pos]);
            pos += 1;
        }
    }
    if !pending.is_empty() {
        flush(&mut w, &mut pending);
    }
    let stream = w.finish();
    let mut out = TAG.to_vec();
    out.extend_from_slice(&18u16.to_be_bytes());
    out.extend_from_slice(&[9, 1]);
    out.extend_from_slice(&(input.len() as u32).to_be_bytes());
    out.extend_from_slice(&3u16.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend(stream);
    out
}

#[test]
fn a_run_of_literals_then_an_overlapping_copy() {
    // "abc", then copy 6 bytes from 3 back (overlapping itself), then one literal.
    let mut w = Writer::default();
    put_length(&mut w, 0);
    put_literals(&mut w, 3);
    for c in b"abc" {
        w.put(u32::from(*c), 8);
    }
    put_length(&mut w, 6 - 3); // after a short run, a copy's length code is its length - 3
    put_distance(&mut w, 3, 3);
    put_length(&mut w, 0);
    put_literals(&mut w, 1);
    w.put(u32::from(b'X'), 8);
    let mut data = TAG.to_vec();
    data.extend_from_slice(&[0, 18, 9, 1, 0, 0, 0, 10, 0, 3, 0, 0, 0, 0]);
    data.extend(w.finish());
    assert_eq!(header(&data), Some(Header { version: 9, len: 18, expanded: 10, decompressor: Some(3) }));
    assert_eq!(decompress(&data).unwrap(), b"abcabcabcX");
}

/// Text with repeats near and far, so every distance code and length range is used.
fn sample(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut seed = 0x1234_5678u32;
    let words: [&[u8]; 6] = [b"move.l ", b"jsr ", b"_GetResource ", b"\x4e\x75", b"0123456789abcdef", b"\x00\x00\x00\x00\x00\x00"];
    while out.len() < len {
        seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
        let r = seed >> 16;
        match r % 7 {
            0 | 1 => out.extend_from_slice(words[(r as usize / 7) % words.len()]),
            2 if out.len() > 300 => {
                // Repeat a stretch from far back.
                let back = 1 + (r as usize * 37) % out.len();
                let n = 3 + (r as usize % 900);
                let from = out.len() - back;
                for j in 0..n.min(back) {
                    out.push(out[from + j]);
                }
            }
            _ => out.push((r >> 3) as u8),
        }
    }
    out.truncate(len);
    out
}

#[test]
fn what_is_compressed_expands_to_the_same_bytes() {
    for len in [0usize, 1, 2, 5, 11, 64, 300, 2000, 0x700, 70_000, 0x2c000] {
        let input = sample(len);
        let packed = compress(&input);
        assert_eq!(decompress(&packed).unwrap(), input, "length {len}");
    }
}

#[test]
fn other_decompressors_and_headers_are_named_not_guessed() {
    let mut data = compress(b"hello hello hello");
    data[13] = 7;
    assert!(matches!(decompress(&data), Err(FormatError::Unsupported(m)) if m.contains("dcmp 7")));
    data[6] = 7;
    assert_eq!(header(&data).unwrap().decompressor, None);
    assert!(matches!(decompress(&data), Err(FormatError::Unsupported(m)) if m.contains("version 7")));
    assert_eq!(header(b"\0\0\0\0rest"), None);
}

/// A version 8 header (System 7.0 and 7.1): the decompressor's id at 14, after two buffer sizes.
fn v8(id: u8, expanded: usize, stream: &[u8]) -> Vec<u8> {
    let mut d = TAG.to_vec();
    d.extend_from_slice(&[0, 18, 8, 1]);
    d.extend_from_slice(&(expanded as u32).to_be_bytes());
    d.extend_from_slice(&[0x28, 3, 0, id, 0, 0]);
    d.extend_from_slice(stream);
    d
}

/// `dcmp` 0: a literal run, one remembered and copied back, a constant word, a filled word and a
/// rebuilt jump table.
#[test]
fn dcmp0_runs_copies_constants_and_jump_tables() {
    let stream = [
        0x02, b'A', b'B', b'C', b'D', // 4 literal bytes
        0x11, b'E', b'F', // 2 bytes, remembered as run 0
        0x23, // run 0 again
        0x4e, // constant word 3: 4E75
        0xfe, 0x03, 0x05, 0x01, // the word 5, twice
        0xfe, 0x00, 0x01, 0x01, 0x0a, // jump table for segment 1, one entry, next offset 10
        0xff,
    ];
    let want: Vec<u8> = [&b"ABCDEFEF"[..], &[0x4e, 0x75, 0, 5, 0, 5], &[0x3f, 0x3c, 0, 1, 0xa9, 0xf0, 0, 10, 0x3f, 0x3c, 0, 1, 0xa9, 0xf0]].concat();
    let data = v8(0, want.len(), &stream);
    assert_eq!(header(&data).unwrap().decompressor, Some(0));
    assert_eq!(decompress(&data).unwrap(), want);
    // A copy of a run never remembered is an error, as is writing past the header's size.
    assert!(decompress(&v8(0, 4, &[0x24, 0xff])).is_err());
    assert!(decompress(&v8(0, 2, &[0xfe, 0x02, 0x00, 0x7f, 0xff])).is_err());
}

/// `dcmp` 1: byte-sized runs and copies, and a constant byte pair.
#[test]
fn dcmp1_runs_copies_and_pairs() {
    let stream = [0x01, b'x', b'y', 0x10, b'z', 0x20, 0xd8, 0xd0, 0x03, b'a', b'b', b'c', 0xff];
    let data = v8(1, 9, &stream);
    assert_eq!(decompress(&data).unwrap(), b"xyzz\x00\x03abc");
}

/// `dcmp` 2: bytes for words from Apple's table, from the data's own table, with tag bytes saying
/// which are literal, and an odd last byte.
#[test]
fn dcmp2_maps_bytes_to_words() {
    let v9 = |expanded: usize, table_size: u8, flags: u8, stream: &[u8]| {
        let mut d = TAG.to_vec();
        d.extend_from_slice(&[0, 18, 9, 1]);
        d.extend_from_slice(&(expanded as u32).to_be_bytes());
        d.extend_from_slice(&[0, 2, 0, 0, table_size, flags]);
        d.extend_from_slice(stream);
        d
    };
    let builtin = |b: u8| DCMP2_TABLE[usize::from(b)].to_be_bytes();
    assert_eq!(decompress(&v9(4, 0, 0, &[0, 1])).unwrap(), [builtin(0), builtin(1)].concat());
    // Its own two-word table, tagged: mapped, literal, mapped, then an odd byte.
    let stream = [0x12, 0x34, 0xab, 0xcd, 0b1010_0000, 1, 0xee, 0xff, 0, 0x99];
    assert_eq!(decompress(&v9(7, 1, 3, &stream)).unwrap(), [0xab, 0xcd, 0xee, 0xff, 0x12, 0x34, 0x99]);
    // A byte past its own table is an error.
    assert!(decompress(&v9(2, 0, 1, &[0, 1, 5])).is_err());
}

#[test]
fn a_damaged_stream_is_an_error_never_a_panic() {
    let data = compress(&sample(5000));
    for cut in (0..data.len()).step_by(13) {
        let _ = decompress(&data[..cut]);
    }
    let mut seed = 7u32;
    for _ in 0..400 {
        let mut g = data.clone();
        for _ in 0..4 {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
            let at = 14 + (seed >> 8) as usize % (g.len() - 14);
            g[at] ^= 1 << (seed % 8);
        }
        let _ = decompress(&g);
    }
    // A size beyond what a resource can hold is refused before anything is written.
    let mut big = data.clone();
    big[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(decompress(&big).is_err());
}

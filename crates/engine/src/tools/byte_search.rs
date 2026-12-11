//! Byte-pattern search over a whole file: hex signatures with `??` wildcards and/or text in UTF-8
//! and UTF-16LE. Matches are listed by file offset; for native programs each also gets its virtual
//! address and containing section. Read-only, bounded and paged.

use super::native_common::{hex, image, params_json, select_document, spec};
use super::static_input::{self, builder};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_evidence::{Authority, Confidence, Coverage, CoverageStatus, Limitation, Location, ToolError};
use craft_anything_formats::Binary;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub fn specs() -> Vec<ToolSpec> {
    vec![spec(
        "native_bytes_find",
        "Search for bytes",
        "Find every place a byte signature or a piece of text occurs in a file (an absolute path, or the active target). `pattern` is hex byte pairs with `??` for any byte and `?` for any half byte (spaces optional, e.g. `48 8B ?? 24`, or `2?7C` for a 68k `movea.l #` to any register); `text` is searched as UTF-8 and/or UTF-16LE. Matches are ordered by file offset and paged (offset/limit); for ELF, PE and Mach-O programs each match also carries its virtual address and containing section when the bytes are mapped. Overlapping matches are all reported. At most 100000 matches are retained, in file-offset order across all queries.",
        "Find where a byte pattern or a word appears inside a file.",
        Toolset::Native,
        Effects::EVIDENCE,
        Requires::Nothing,
        schema_of::<SearchBytesParams>,
        native_bytes_find,
    )]
}

/// Most matches counted before the search stops.
const MAX_MATCHES: usize = 100_000;
/// Longest pattern accepted, in bytes.
const MAX_PATTERN: usize = 1024;
/// Bytes of each match echoed back.
const ECHO: usize = 64;

fn d_limit() -> usize {
    100
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TextEncoding {
    Utf8,
    Utf16le,
    /// Both UTF-8 and UTF-16LE (default).
    #[default]
    Both,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchBytesParams {
    /// Absolute path of the file to search; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    /// Open document (id or name) to search instead of the active one; ignored with path.
    #[serde(default)]
    pub document: Option<String>,
    /// Hex byte pairs with `??` wildcards (`?` for a half byte), e.g. "48 8B ?? 24 ?? 00" or "2?7C".
    #[serde(default)]
    pub pattern: Option<String>,
    /// Text to find (exact, case-sensitive).
    #[serde(default)]
    pub text: Option<String>,
    /// How `text` is encoded in the file: utf8, utf16le or both (default).
    #[serde(default)]
    pub encoding: TextEncoding,
    /// First match of the page (0-based).
    #[serde(default)]
    pub offset: usize,
    /// Matches per page (1–1000, default 100).
    #[serde(default = "d_limit")]
    pub limit: usize,
}

/// One byte of a signature: the bits it must have, and which bits are checked (`0` matches anything).
type Pat = Vec<(u8, u8)>;

/// Parse hex byte pairs with `?` wildcards, a whole byte (`??`) or half of one (`4?`, `?F`): an
/// opcode with a register in its low bits is written that way (whitespace ignored). The System 6
/// builder searched the ROM for `2?7C` and was refused.
fn parse_pattern(s: &str) -> Result<Pat, ToolError> {
    let compact: Vec<char> = s.chars().filter(|c| !c.is_whitespace()).collect();
    let bad = || {
        ToolError::invalid(format!("pattern {s:?} is not hex byte pairs with ? wildcards"))
            .with_remediation("Write it like \"48 8B ?? 24\", or \"2?7C\" for any digit in one place.")
    };
    if compact.is_empty() {
        return Err(bad());
    }
    if let Some(c) = compact.iter().find(|c| **c != '?' && !c.is_ascii_hexdigit()) {
        return Err(ToolError::invalid(format!("pattern {s:?} has {c:?}, which is neither a hex digit nor ?"))
            .with_remediation("Write it like \"48 8B ?? 24\", or \"2?7C\" for any digit in one place."));
    }
    if !compact.len().is_multiple_of(2) {
        let last = s.split_whitespace().last().unwrap_or_default();
        return Err(ToolError::invalid(format!("pattern {s:?} has {} hex digits, an odd number, so its last byte is half written", compact.len()))
            .with_remediation(format!("Give every byte two digits: \"{last}?\" or \"?{last}\" if one digit may be anything, or \"0{last}\".")));
    }
    let nibble = |c: char| if c == '?' { Some((0u8, 0u8)) } else { c.to_digit(16).map(|d| (d as u8, 0xf)) };
    let mut out = Vec::with_capacity(compact.len() / 2);
    for pair in compact.chunks(2) {
        let (a, b) = match pair {
            [a, b] => (*a, *b),
            _ => return Err(bad()),
        };
        let (Some((hv, hm)), Some((lv, lm))) = (nibble(a), nibble(b)) else { return Err(bad()) };
        out.push((hv << 4 | lv, hm << 4 | lm));
    }
    if out.iter().all(|(_, m)| *m == 0) {
        return Err(ToolError::invalid("the pattern needs at least one concrete byte, not only ?? wildcards"));
    }
    if out.len() > MAX_PATTERN {
        return Err(ToolError::invalid(format!("the pattern is {} bytes; the limit is {MAX_PATTERN}", out.len())));
    }
    Ok(out)
}

/// Whether `window` matches `pat` byte for byte.
fn matches(window: &[u8], pat: &Pat) -> bool {
    window.len() == pat.len() && window.iter().zip(pat).all(|(b, (v, m))| b & m == *v)
}

/// Start offsets of every (overlapping) match of `pat` in `data`, up to `cap`. The flag is true
/// when the cap or cancellation stopped the scan. Anchors on the first whole concrete byte so the
/// inner loop is a byte search; a pattern with none (only half bytes) is tried at every offset.
fn find_all(data: &[u8], pat: &Pat, cap: usize, cancelled: &dyn Fn() -> bool) -> (Vec<usize>, bool) {
    const CHECK_WORK: usize = 8 << 20;
    let mut hits = Vec::new();
    let Some((anchor, first)) = pat.iter().position(|(_, m)| *m == 0xff).and_then(|i| pat.get(i).map(|(v, _)| (i, *v))) else {
        for start in 0..data.len().saturating_sub(pat.len().saturating_sub(1)) {
            if start % (8 << 20) == 0 && cancelled() {
                return (hits, true);
            }
            if data.get(start..start + pat.len()).is_some_and(|w| matches(w, pat)) {
                if hits.len() >= cap {
                    return (hits, true);
                }
                hits.push(start);
            }
        }
        return (hits, false);
    };
    let mut i = anchor;
    let mut work_until_check = 0usize;
    while i < data.len() {
        if work_until_check == 0 {
            if cancelled() {
                return (hits, true);
            }
            work_until_check = CHECK_WORK;
        }
        // Bound anchor scans too: position() may otherwise traverse the rest
        // of the file without finding a byte and reaching a cancellation check.
        let end = i + (data.len() - i).min(work_until_check);
        let Some(p) = data[i..end].iter().position(|&b| b == first) else {
            work_until_check -= end - i;
            i = end;
            continue;
        };
        work_until_check -= p + 1;
        let at = i + p;
        let start = at - anchor;
        // Each candidate costs up to pat.len() comparisons. Counting only
        // anchor positions delays cancellation for long, repeated near matches.
        work_until_check = work_until_check.saturating_sub(pat.len());
        let ok = data.get(start..start + pat.len()).is_some_and(|w| matches(w, pat));
        if ok {
            if hits.len() >= cap {
                return (hits, true);
            }
            hits.push(start);
        }
        i = at + 1;
    }
    (hits, false)
}

#[derive(Debug, Serialize)]
struct Hit {
    file_offset: u64,
    file_offset_hex: String,
    /// pattern, utf8 or utf16le
    matched: &'static str,
    length: usize,
    bytes: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    section: Option<String>,
}

fn native_bytes_find(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: SearchBytesParams = parse_params(params)?;
    let mut needles: Vec<(&'static str, Pat)> = Vec::new();
    if let Some(pt) = p.pattern.as_deref().filter(|s| !s.trim().is_empty()) {
        needles.push(("pattern", parse_pattern(pt)?));
    }
    if let Some(t) = p.text.as_deref().filter(|s| !s.is_empty()) {
        if t.len() > MAX_PATTERN {
            return Err(ToolError::invalid(format!("text is {} bytes; the limit is {MAX_PATTERN}", t.len())));
        }
        if p.encoding != TextEncoding::Utf16le {
            needles.push(("utf8", t.bytes().map(|b| (b, 0xff)).collect()));
        }
        if p.encoding != TextEncoding::Utf8 {
            needles.push(("utf16le", t.encode_utf16().flat_map(u16::to_le_bytes).map(|b| (b, 0xff)).collect()));
        }
    }
    if needles.is_empty() {
        return Err(ToolError::invalid("give pattern (hex with ?? wildcards) or text to search for"));
    }
    if p.path.is_none() {
        select_document(ctx, &p.document)?;
    }
    let input = static_input::load(ctx, p.path.as_deref(), static_input::DEFAULT_MAX_BYTES)?;
    // An empty file has nothing to search: "0 matches" read as "not in it". A classic Mac file kept
    // as NAME (its data fork, often empty) with NAME.rsrc beside it has its code and strings in the
    // latter, and the System 6 builder searched the empty Finder for a string in its resources.
    if input.bytes.is_empty() {
        let fork = p.path.as_deref().map(std::path::Path::new).and_then(resource_fork_beside);
        let err = ToolError::invalid(format!("{} is empty (0 bytes), so there is nothing in it to search.", input.name));
        return Err(match fork {
            Some(f) => err.with_remediation(format!("Its resource fork is beside it: search {} instead.", f.display())),
            None => err.with_remediation("Search the file that holds the content, or check the path."),
        });
    }
    ctx.report(None, format!("Searching {} ({} bytes)", input.name, input.bytes.len()));

    // Address mapping for native programs: the cached image for the active target, a fresh parse for a path.
    let cached = if p.path.is_none() { image(ctx).ok() } else { None };
    let parsed = if cached.is_none() { craft_anything_formats::parse_binary(&input.bytes).ok() } else { None };
    let bin: Option<&Binary> = cached.as_ref().map(|i| &i.0.bin).or(parsed.as_ref());

    let cancel = ctx.cancel.clone();
    let mut hits: Vec<(usize, usize, &'static str)> = Vec::new();
    let mut capped = false;
    for (what, pat) in &needles {
        // A later query can have earlier matches even when the preceding query filled the cap.
        // Its first MAX_MATCHES are sufficient to find the first MAX_MATCHES of the union.
        let (found, stopped) = find_all(&input.bytes, pat, MAX_MATCHES, &|| cancel.is_cancelled());
        ctx.cancel.check()?;
        capped |= stopped;
        hits.extend(found.into_iter().map(|o| (o, pat.len(), *what)));
        hits.sort_unstable();
        capped |= hits.len() > MAX_MATCHES;
        hits.truncate(MAX_MATCHES);
    }

    let limit = p.limit.clamp(1, 1000);
    let rows: Vec<Hit> = hits
        .iter()
        .skip(p.offset)
        .take(limit)
        .map(|&(off, len, matched)| {
            let va = bin.and_then(|b| b.offset_to_va(off as u64));
            Hit {
                file_offset: off as u64,
                file_offset_hex: hex(off as u64),
                matched,
                length: len,
                bytes: input.bytes.get(off..off + len.min(ECHO)).map(hex::encode).unwrap_or_default(),
                address: va.map(hex),
                section: va.and_then(|a| bin.and_then(|b| b.section_at(a))).map(|s| s.name.clone()),
            }
        })
        .collect();
    let mut cov = Coverage::page(rows.len() as u64, hits.len() as u64, p.offset as u64);
    if capped {
        cov.status = CoverageStatus::Partial;
        cov.total = None;
    }

    let what = needles.iter().map(|(w, _)| *w).collect::<Vec<_>>().join(" + ");
    let summary = format!(
        "{}{} match(es) for {what} in {}{}.",
        if capped { "at least " } else { "" },
        hits.len(),
        input.name,
        if rows.is_empty() { String::new() } else { format!("; showing {} from #{}", rows.len(), p.offset) }
    );
    let mut lims = vec![Limitation::new(
        "file_bytes_only",
        "The file's bytes are searched as stored: compressed, encrypted or packed regions and data built at run time are not seen, so no match is not proof of absence.",
    )];
    if bin.is_none() {
        lims.push(Limitation::new("no_addresses", "This file is not a readable ELF, PE or Mach-O program, so matches carry file offsets only."));
    } else {
        lims.push(Limitation::new("unmapped_regions", "Matches in headers, overlays or debug data that are not loaded into memory have no virtual address."));
    }
    if capped {
        lims.push(Limitation::new("match_cap", format!("Counting stopped at {MAX_MATCHES} matches; use a more specific pattern.")));
    }
    let mut b = builder(ctx, "native_bytes_find", input.subject.clone(), params_json(&p))
        .result(json!({
            "path": input.path,
            "file_size": input.bytes.len(),
            "searched_for": needles.iter().map(|(w, pat)| json!({"kind": w, "length": pat.len()})).collect::<Vec<_>>(),
            "total_matches": hits.len(),
            "match_cap_reached": capped,
            "native_container": bin.map(|b| b.format),
            "offset": p.offset,
            "limit": limit,
            "matches": rows,
        }))
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::OriginalFiles)
        .limitations(lims)
        .coverage(cov);
    for &(off, _, _) in hits.iter().skip(p.offset).take(8) {
        b = b.location(Location::new("file_offset", hex(off as u64)));
    }
    Ok(ToolOutput::evidence(b.build()?))
}

/// A classic Mac file's resource fork kept beside its data fork, as `NAME.rsrc` or `NAME.rsrc.d`.
fn resource_fork_beside(path: &std::path::Path) -> Option<std::path::PathBuf> {
    let name = path.file_name()?.to_string_lossy().into_owned();
    [".rsrc", ".rsrc.d"].iter().map(|ext| path.with_file_name(format!("{name}{ext}"))).find(|p| p.metadata().is_ok_and(|m| m.len() > 0))
}

#[cfg(test)]
mod tests {
    use super::super::native_common::test_support::{call, call_err, engine_with};
    use super::{find_all, parse_pattern};
    use crate::Engine;
    use craft_anything_testkit as tk;
    use serde_json::json;
    use std::cell::Cell;

    #[test]
    fn cancellation_is_checked_when_no_anchor_matches() {
        let data = vec![0; 16 << 20];
        for stop_at in [1, 2] {
            let checks = Cell::new(0);
            let (hits, stopped) = find_all(&data, &vec![(1, 0xff)], 100, &|| {
                checks.set(checks.get() + 1);
                checks.get() >= stop_at
            });
            assert!(stopped, "a cancelled search scanned the whole input without an anchor");
            assert!(hits.is_empty());
            assert_eq!(checks.get(), stop_at);
        }
    }

    #[test]
    fn cancellation_counts_near_match_comparisons() {
        let data = vec![0; 32 << 10];
        let mut pattern = vec![(0, 0xff); 1024];
        pattern[1023] = (1, 0xff);
        let checks = Cell::new(0);
        let (hits, stopped) = find_all(&data, &pattern, 100, &|| {
            checks.set(checks.get() + 1);
            checks.get() >= 2
        });
        assert!(stopped, "long near matches completed without a cancellation check");
        assert!(hits.is_empty());
        assert_eq!(checks.get(), 2);
    }

    #[test]
    fn scan_boundaries_preserve_wildcards_and_overlaps() {
        let boundary = 8 << 20;
        let mut data = vec![0; boundary + 8];
        data[boundary - 1..boundary + 2].fill(0xaa);
        let (hits, stopped) = find_all(&data, &parse_pattern("?? aa aa ??").unwrap(), 100, &|| false);
        assert_eq!(hits, vec![boundary - 2, boundary - 1]);
        assert!(!stopped);

        data.fill(0);
        data[boundary + 1..boundary + 3].fill(0xaa);
        let (hits, stopped) = find_all(&data, &parse_pattern("?? aa aa ??").unwrap(), 100, &|| false);
        assert_eq!(hits, vec![boundary]);
        assert!(!stopped);
    }

    #[test]
    fn pattern_parsing() {
        assert_eq!(parse_pattern("48 8b ?? 24").unwrap(), vec![(0x48, 0xff), (0x8b, 0xff), (0, 0), (0x24, 0xff)]);
        // Half bytes, as the System 6 builder wrote them for 68k opcodes.
        assert_eq!(parse_pattern("2?7C ?F").unwrap(), vec![(0x20, 0xf0), (0x7c, 0xff), (0x0f, 0x0f)]);
        assert!(parse_pattern("?? ?").is_err());
        assert_eq!(parse_pattern("488B??").unwrap().len(), 3);
        assert!(parse_pattern("?? ??").is_err());
        assert!(parse_pattern("4").is_err());
        assert!(parse_pattern("zz").is_err());
        assert!(parse_pattern("").is_err());
    }

    /// The System 6 builder's `1D 7C ?? 0C 2` was refused as "not hex byte pairs", and it left the
    /// tool for a script of its own. The refusal says which byte is half written and how to finish it.
    #[test]
    fn a_half_written_last_byte_is_named_with_its_fixes() {
        let e = parse_pattern("1D 7C ?? 0C 2").unwrap_err();
        assert!(e.message.contains("odd"), "{e:?}");
        let fix = e.remediation.unwrap_or_default();
        assert!(fix.contains("\"2?\"") && fix.contains("\"02\""), "{fix}");
        let e = parse_pattern("1D 7G").unwrap_err();
        assert!(e.message.contains("'G'"), "{e:?}");
    }

    #[test]
    fn wildcards_and_overlaps() {
        let data = b"\x00\xaa\xaa\xaa\x01\xaa\x02\xaa";
        let (h, capped) = find_all(data, &parse_pattern("aa aa").unwrap(), 100, &|| false);
        assert_eq!(h, vec![1, 2]);
        assert!(!capped);
        let (h, _) = find_all(data, &parse_pattern("?? aa ?? aa").unwrap(), 100, &|| false);
        assert_eq!(h, vec![0, 2, 4]);
        let (h, capped) = find_all(data, &parse_pattern("aa").unwrap(), 2, &|| false);
        assert_eq!(h.len(), 2);
        assert!(capped);
        // A pattern longer than the data, or hanging off the end, never matches.
        let (h, _) = find_all(b"\xaa", &parse_pattern("aa bb").unwrap(), 10, &|| false);
        assert!(h.is_empty());
        // `movea.l #$e00,a0` and `,a1` (207C, 227C), not `move.l #` (203C): with and without a whole byte.
        let code = b"\x20\x7c\x00\x00\x0e\x00\x22\x7c\x00\x00\x0e\x00\x20\x3c\x00\x00\x0e\x00";
        let (h, _) = find_all(code, &parse_pattern("2?7C 0000 0E00").unwrap(), 10, &|| false);
        assert_eq!(h, vec![0, 6]);
        let (h, _) = find_all(code, &parse_pattern("2? ?C").unwrap(), 10, &|| false);
        assert_eq!(h, vec![0, 6, 12]);
    }

    #[test]
    fn finds_text_with_addresses_in_a_native_target() {
        let (elf, l) = tk::elf64(tk::ElfArch::X86_64, true);
        let e = engine_with("prog", &elf);
        let v = call(&e, "native_bytes_find", json!({"text": tk::HELLO, "encoding": "utf8"}));
        let r = &v["result"];
        assert_eq!(r["total_matches"], 1);
        let m = &r["matches"][0];
        assert_eq!(m["file_offset"], tk::ELF_RODATA_OFF);
        assert_eq!(m["address"], format!("{:#x}", l.rodata_va));
        assert_eq!(m["section"], ".rodata");
        assert_eq!(m["matched"], "utf8");
    }

    #[test]
    fn utf16_paging_and_errors_on_a_path() {
        let mut data = b"xx".to_vec();
        for _ in 0..3 {
            data.extend("Hi!".encode_utf16().flat_map(u16::to_le_bytes));
            data.extend(b"Hi!");
        }
        let p = tk::temp_file("blob.bin", &data);
        let e = Engine::new(crate::testing::session());
        let v = call(&e, "native_bytes_find", json!({"path": p, "text": "Hi!", "limit": 2, "offset": 1}));
        assert_eq!(v["result"]["total_matches"], 6);
        assert_eq!(v["result"]["matches"].as_array().unwrap().len(), 2);
        assert_eq!(v["coverage"]["next_offset"], 3);
        assert!(v["result"]["native_container"].is_null());
        let v = call(&e, "native_bytes_find", json!({"path": p, "pattern": "48 00 ?? 00 21 00"}));
        assert_eq!(v["result"]["total_matches"], 3);
        assert_eq!(v["result"]["matches"][0]["file_offset"], 2);
        call_err(&e, "native_bytes_find", json!({"path": p}));
        call_err(&e, "native_bytes_find", json!({"path": p, "pattern": "?? ??"}));
    }

    /// The System 6 builder searched source/system/Finder, the Finder's empty data fork, and was
    /// told "0 match(es)": an empty file says it's empty, and names the resource fork beside it.
    #[test]
    fn an_empty_file_says_so_and_names_its_resource_fork() {
        let d = tempfile::tempdir().unwrap();
        let finder = d.path().join("Finder");
        std::fs::write(&finder, b"").unwrap();
        let e = Engine::new(crate::testing::session());
        let alone = call_err(&e, "native_bytes_find", json!({"path": finder, "text": "Trash"}));
        assert!(alone.message.contains("is empty (0 bytes)"), "{}", alone.message);
        std::fs::write(d.path().join("Finder.rsrc"), b"..Trash..").unwrap();
        let err = call_err(&e, "native_bytes_find", json!({"path": finder, "text": "Trash"}));
        assert!(err.remediation.as_deref().is_some_and(|r| r.contains("Finder.rsrc")), "{:?}", err.remediation);
        let v = call(&e, "native_bytes_find", json!({"path": d.path().join("Finder.rsrc"), "text": "Trash"}));
        assert_eq!(v["result"]["total_matches"], 1);
    }
}

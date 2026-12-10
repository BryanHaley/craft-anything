//! What a matching build needs from each toolchain, whatever its language: the catalogue's
//! `[[toolchain]]` entries. An entry says what the toolchain writes (machine code, .NET IL, Java or
//! Dalvik bytecode, Visual Basic P-code), what one matched unit is, whether units are compiled one
//! at a time into the original's split or the module is rebuilt whole, the language written back,
//! what its library code is, and the debug information it leaves. A module whose toolchain has no
//! entry is listed as not matched yet, with the reason, and still counts in the share.

use serde::{Deserialize, Serialize};

/// What a toolchain writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Code {
    /// Machine code.
    Native,
    /// .NET's IL (CIL).
    Cil,
    /// Java bytecode (class files, jars).
    Jvm,
    /// Android's Dalvik bytecode (dex).
    Dex,
    /// Visual Basic's P-code, run by its runtime.
    VbPcode,
}

impl Code {
    pub fn name(self) -> &'static str {
        match self {
            Code::Native => "machine code",
            Code::Cil => ".NET IL",
            Code::Jvm => "Java bytecode",
            Code::Dex => "Dalvik bytecode",
            Code::VbPcode => "Visual Basic P-code",
        }
    }
}

/// How a module is rebuilt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Rebuild {
    /// Units compiled one at a time into the split of the original, the rest assembly
    /// (`native_reasm_hybrid`).
    Hybrid,
    /// The module rebuilt whole by its own build, then scored unit by unit (`native_reasm_whole`).
    Whole,
}

/// One toolchain's entry.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// The compiler families it covers (`msvc`; `gcc` and `djgpp`).
    pub families: Vec<String>,
    pub name: String,
    pub languages: Vec<String>,
    pub code: Vec<Code>,
    pub unit: String,
    pub rebuild: Rebuild,
    pub writes: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub versions: Option<String>,
    pub library: String,
    /// File names (`*` any run of characters, case ignored) of its runtime's modules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runtime_modules: Vec<String>,
    pub debug: Vec<String>,
    pub trial: String,
    /// Option sets the trial tries, best guess first, for a whole-module rebuild whose options
    /// the module doesn't record (C and C++ take theirs from the tells instead).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<Vec<String>>,
}

/// Every entry, in catalogue order.
pub fn entries() -> &'static [Entry] {
    super::catalogue().map(|c| c.toolchain.as_slice()).unwrap_or(&[])
}

/// The entry for a compiler family (`msvc`, `csc`, `rustc`).
pub fn entry(family: &str) -> Option<&'static Entry> {
    entries().iter().find(|e| e.families.iter().any(|f| f.eq_ignore_ascii_case(family)))
}

/// The entry a module's toolchain matches through, or why it can't be matched yet: no compiler
/// named, or one the catalogue has no entry for. A module that isn't matchable still counts in the
/// application's share, at nothing matched.
pub fn matchable(family: Option<&str>) -> Result<&'static Entry, String> {
    let Some(family) = family else {
        return Err("its compiler isn't known yet, so nothing says how to rebuild it".into());
    };
    entry(family).ok_or_else(|| {
        format!(
            "there's no catalogue entry for its toolchain ({family}) yet: nothing says what its unit is, how to rebuild it or how to score it, so it is listed as not matched yet"
        )
    })
}

/// Whether `name` fits `pattern`, where `*` stands for any run of characters; case ignored.
pub fn glob(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let n: Vec<char> = name.to_lowercase().chars().collect();
    // Iterative wildcard match, backtracking to the last star.
    let (mut i, mut j, mut star, mut mark) = (0usize, 0usize, None::<usize>, 0usize);
    while j < n.len() {
        if i < p.len() && p[i] != '*' && p[i] == n[j] {
            i += 1;
            j += 1;
        } else if i < p.len() && p[i] == '*' {
            star = Some(i);
            mark = j;
            i += 1;
        } else if let Some(s) = star {
            i = s + 1;
            mark += 1;
            j = mark;
        } else {
            return false;
        }
    }
    p[i..].iter().all(|&c| c == '*')
}

/// The toolchain whose runtime a module file (by name) is part of: a module shipped beside a
/// program that isn't the program's own.
pub fn runtime_of(file_name: &str) -> Option<&'static Entry> {
    entries().iter().find(|e| e.runtime_modules.iter().any(|p| glob(p, file_name)))
}

/// What a file holds, told from its first bytes and headers: the code it carries and the family
/// that usually writes it, when the file itself says (a .NET assembly, a class file, a jar, a dex,
/// a Visual Basic program). `None` for anything else, whose compiler `identify` names.
pub fn code_of(data: &[u8]) -> Option<(Code, &'static str)> {
    if data.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE]) && data.len() >= 8 && u16::from_be_bytes([data[6], data[7]]) >= 45 {
        // A class file (a Mach-O fat binary shares the magic, with a small count where the
        // class file has its major version, 45 or more).
        return Some((Code::Jvm, "javac"));
    }
    if data.starts_with(b"dex\n") {
        return Some((Code::Dex, "d8"));
    }
    if data.starts_with(b"PK\x03\x04") && jar_has_classes(data) {
        return Some((Code::Jvm, "javac"));
    }
    let h = crate::pe::headers(data).ok()?;
    if let Some(vb) = crate::vb6::header(data, &h) {
        return Some((if vb.native { Code::Native } else { Code::VbPcode }, "vb6"));
    }
    if h.data_dirs.get(14).is_some_and(|&(rva, size)| rva != 0 && size != 0) {
        return Some((Code::Cil, "csc"));
    }
    None
}

/// Whether a zip's central directory names a `.class` file (read from its end, bounded).
fn jar_has_classes(data: &[u8]) -> bool {
    const MAX_ENTRIES: usize = 200_000;
    let tail_from = data.len().saturating_sub(65_557);
    let Some(eocd) = data[tail_from..].windows(4).rposition(|w| w == b"PK\x05\x06").map(|p| tail_from + p) else { return false };
    let rd16 = |o: usize| data.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize);
    let rd32 = |o: usize| data.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize);
    let (Some(count), Some(mut at)) = (rd16(eocd + 10), rd32(eocd + 16)) else { return false };
    for _ in 0..count.min(MAX_ENTRIES) {
        if data.get(at..at + 4) != Some(b"PK\x01\x02") {
            return false;
        }
        let (Some(nl), Some(el), Some(cl)) = (rd16(at + 28), rd16(at + 30), rd16(at + 32)) else { return false };
        if data.get(at + 46..at + 46 + nl).is_some_and(|n| n.ends_with(b".class")) {
            return true;
        }
        at += 46 + nl + el + cl;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_entry_names_its_unit_rebuild_and_debug_information() {
        let all = entries();
        assert!(!all.is_empty());
        let mut seen = std::collections::BTreeSet::new();
        for e in all {
            assert!(!e.families.is_empty() && !e.code.is_empty() && !e.unit.is_empty() && !e.writes.is_empty() && !e.trial.is_empty(), "{}", e.name);
            for f in &e.families {
                assert!(seen.insert(f.clone()), "{f} has two entries");
            }
        }
        // The languages the matching mode covers first each have an entry.
        for family in ["msvc", "gcc", "clang", "csc", "vb6", "rustc", "go", "swiftc", "delphi", "fpc", "javac", "d8", "watcom", "borland"] {
            assert!(entry(family).is_some(), "{family} has no entry");
        }
    }

    #[test]
    fn a_toolchain_without_an_entry_is_not_matched_yet_and_says_why() {
        let why = matchable(Some("nim")).unwrap_err();
        assert!(why.contains("nim") && why.contains("not matched yet"));
        assert!(matchable(None).is_err());
        assert!(matchable(Some("MSVC")).is_ok());
    }

    #[test]
    fn a_runtime_module_is_told_by_its_file_name() {
        assert!(runtime_of("VCRUNTIME140.dll").is_some_and(|e| e.families.iter().any(|f| f == "msvc")));
        assert!(runtime_of("libstdc++-6.dll").is_some());
        assert!(runtime_of("MSVBVM60.DLL").is_some_and(|e| e.families.iter().any(|f| f == "vb6")));
        assert!(runtime_of("sort.exe").is_none());
        // A program's own jar isn't a runtime because it is a jar.
        assert!(runtime_of("app.jar").is_none() && runtime_of("kotlin-stdlib-1.9.0.jar").is_some());
        assert!(glob("api-ms-win-crt-*.dll", "api-ms-win-crt-runtime-l1-1-0.dll"));
        assert!(!glob("msvcr*.dll", "msvcrt.exe"));
        assert!(glob("*", ""));
    }

    #[test]
    fn a_class_file_dex_and_jar_are_told_from_their_bytes() {
        let class = [0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 61];
        assert_eq!(code_of(&class), Some((Code::Jvm, "javac")));
        // A Mach-O fat header has two architectures where a class file has its version.
        assert_eq!(code_of(&[0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 2]), None);
        assert_eq!(code_of(b"dex\n035\0"), Some((Code::Dex, "d8")));
        // A minimal zip whose one entry is a class.
        let mut zip = Vec::new();
        let name = b"a/B.class";
        let cd_at = zip.len();
        zip.extend_from_slice(b"PK\x01\x02");
        zip.extend_from_slice(&[0u8; 24]);
        zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
        zip.extend_from_slice(&[0u8; 16]);
        zip.extend_from_slice(name);
        zip.extend_from_slice(b"PK\x05\x06");
        zip.extend_from_slice(&[0u8; 6]);
        zip.extend_from_slice(&1u16.to_le_bytes());
        zip.extend_from_slice(&[0u8; 4]);
        zip.extend_from_slice(&(cd_at as u32).to_le_bytes());
        zip.extend_from_slice(&[0u8; 2]);
        let mut local = b"PK\x03\x04".to_vec();
        local.extend_from_slice(&zip);
        // The central directory moved by the 4-byte prefix.
        let n = local.len();
        local[n - 6..n - 2].copy_from_slice(&4u32.to_le_bytes());
        assert_eq!(code_of(&local), Some((Code::Jvm, "javac")));
        // Truncated or hostile input is nothing, not a panic.
        for cut in 0..local.len() {
            let _ = code_of(&local[..cut]);
        }
    }
}

//! Setting a compiler up for instruction matching: which programs are each family's compiler,
//! what version a compiler says it is when asked, whether a compiler on this computer is the one
//! the original was built with, and how to get one that isn't here. The facts are the catalogue's
//! `[[program]]` and `[[get]]` tables; running programs and downloading are the engine's.

use super::{Catalogue, catalogue, match_pattern};
use serde::{Deserialize, Serialize};

/// The longest banner read for a version.
const MAX_BANNER: usize = 8 << 10;

/// The programs that are one family's compiler.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompilerProgram {
    pub family: String,
    /// File names, as found on disk (`cl.exe`, `gcc`).
    pub names: Vec<String>,
    /// The arguments that make it say its version; empty runs it bare.
    pub version_args: Vec<String>,
    /// Also `gcc-13`, `mips-linux-gnu-gcc-12`: a version after the name, a target before it.
    #[serde(default)]
    pub versioned: bool,
    /// Whether a program of this name on PATH is taken as this compiler (IDO's `cc` isn't).
    #[serde(default = "yes")]
    pub on_path: bool,
    /// The arguments that compile `{source}` to `{output}`, with `{flags}`.
    pub compile: Vec<String>,
    /// The extension of what `compile` writes (`.obj`, `.o`, `.s`).
    pub output: String,
    /// Added for the probe so its result names the compiler (`-g`: debug info's producer).
    #[serde(default)]
    pub probe_args: Vec<String>,
    /// Runs before `compile` for a compiler with no preprocessor of its own (agbcc): program and
    /// arguments. It takes the include, define and undefine flags (`-I`, `-D`, `-U`, `-include`),
    /// and `compile` the file it writes.
    #[serde(default)]
    pub preprocess: Option<Vec<String>>,
    /// Turns the assembly `compile` writes into an object: program and arguments.
    #[serde(default)]
    pub assemble: Option<Vec<String>>,
    /// Links an object whose compiler it doesn't name; a program without a folder is the one
    /// beside the compiler.
    #[serde(default)]
    pub link: Option<Vec<String>>,
}

fn yes() -> bool {
    true
}

/// How to get a compiler that isn't on the computer.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GetCompiler {
    pub family: String,
    /// Version prefixes this entry is for; empty: any version.
    #[serde(default)]
    pub versions: Vec<String>,
    /// `download` (a pinned download, with the person's OK) or `steps` (the person gets it).
    pub how: String,
    /// The compiler's id in the engine table's compilers, for `download`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download: Option<String>,
    pub name: String,
    /// Why it can't be downloaded for the person, for `steps`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    /// What the person does, for `steps`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub steps: Option<String>,
    /// Where to read more or get it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r#where: Option<String>,
}

impl GetCompiler {
    /// Whether this entry is for `version` (any version when it lists none; an unknown version
    /// only matches an entry for any version).
    pub fn covers(&self, version: Option<&str>) -> bool {
        self.versions.is_empty() || version.is_some_and(|v| self.versions.iter().any(|p| v.starts_with(p.as_str())))
    }
}

/// The catalogue's programs for a family.
pub fn program(family: &str) -> Option<&'static CompilerProgram> {
    catalogue().ok()?.program.iter().find(|p| p.family == family)
}

/// Every family the catalogue can find a compiler for.
pub fn families() -> Vec<&'static str> {
    catalogue().map(|c| c.program.iter().map(|p| p.family.as_str()).collect()).unwrap_or_default()
}

/// How to get a compiler of `family` at `version`, best first: the entries for that version, then
/// those for any version.
pub fn how_to_get(family: &str, version: Option<&str>) -> Vec<&'static GetCompiler> {
    let Ok(cat) = catalogue() else { return Vec::new() };
    cat.get.iter().filter(|g| g.family == family && g.covers(version)).collect()
}

/// Whether a file called `name` is a compiler of `family` (by the catalogue's names), and the
/// target its name carries (`mips-linux-gnu` in `mips-linux-gnu-gcc-12`).
pub fn name_is(family: &str, name: &str, from_path: bool) -> Option<Option<String>> {
    let p = program(family)?;
    if from_path && !p.on_path {
        return None;
    }
    let lower = name.to_ascii_lowercase();
    if p.names.iter().any(|n| n.eq_ignore_ascii_case(&lower)) {
        return Some(None);
    }
    if !p.versioned {
        return None;
    }
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    for base in p.names.iter().map(|n| n.trim_end_matches(".exe")) {
        // A version after the name: `gcc-13`, `clang-18`, `gcc-12.4`.
        let front = match stem.rfind(&format!("{base}-")) {
            Some(i) if stem[i + base.len() + 1..].split('.').all(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit())) => &stem[..i],
            _ => match stem.strip_suffix(base) {
                Some(f) => f,
                None => continue,
            },
        };
        if front.is_empty() {
            return Some(None);
        }
        // A target before it (`x86_64-w64-mingw32-`): at least two parts, so `c89-gcc` isn't one.
        let triple = front.strip_suffix('-')?;
        if triple.split('-').count() >= 2 && triple.split('-').all(|w| !w.is_empty() && w.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')) {
            return Some(Some(triple.to_string()));
        }
    }
    None
}

/// The version a compiler says it is, from what it printed when asked (`version_args`).
pub fn version_from_banner(family: &str, text: &str) -> Option<String> {
    let text = text.get(..text.len().min(MAX_BANNER)).unwrap_or(text);
    let after = |marker: &str| -> Option<String> {
        let i = text.find(marker)?;
        version_at(&text[i + marker.len()..])
    };
    match family {
        // "Microsoft (R) C/C++ Optimizing Compiler Version 19.29.30139 for x86"
        "msvc" => after("Version "),
        "clang" => {
            let i = text.find("clang version ")?;
            match_pattern("clang version {version}", &text[i..]).flatten()
        }
        // "GNU C version 2.9-arm-000512 (thumb-elf) …"
        "agbcc" => after("GNU C version "),
        // "Version 2.3.3 build 163": the build too, as it names the release.
        "codewarrior" => {
            let v = after("Version ")?;
            let rest = &text[text.find("Version ")? + 8 + v.len()..];
            Some(match rest.trim_start().strip_prefix("build ").and_then(version_at) {
                Some(b) => format!("{v} build {b}"),
                None => v,
            })
        }
        // "gcc (Ubuntu 13.3.0-6ubuntu2~24.04) 13.3.0", "gcc.exe (Rev7, Built by MSYS2 project) 16.2.0":
        // the last version on the first line.
        _ => text.lines().next()?.split_whitespace().rev().find_map(|w| version_at(w).filter(|v| v.contains('.') && v.len() == w.len())),
    }
}

/// A version at the start of `s`: digits and dots, and a vendor suffix (`2.9-arm-000512`).
fn version_at(s: &str) -> Option<String> {
    if !s.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    let end = s.find(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')).unwrap_or(s.len());
    Some(s[..end].trim_end_matches(['.', '-']).to_string())
}

/// The release a Microsoft compiler of this version (`19.29.30139`) ships in, when the catalogue
/// knows its build.
pub fn msvc_product(version: &str) -> Option<String> {
    let cat: &Catalogue = catalogue().ok()?;
    let mut parts = version.split('.');
    let (major, minor, build) = (parts.next()?, parts.next()?, parts.next()?.parse::<u16>().ok()?);
    let tool = format!("{major}.{minor}");
    cat.msvc_build.iter().find(|b| b.tool_version == tool && (b.builds[0]..=b.builds[1]).contains(&build)).map(|b| b.product.clone())
}

/// Whether a compiler is the one wanted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Sameness {
    /// The same family and version.
    Same,
    /// The same family, another version.
    OtherVersion,
    /// The same family; the versions are written in different ways (a linker's version against a
    /// compiler's, a banner's against an object's), or one isn't known: only compiling with it can
    /// tell (`native_compiler_probe`).
    Unclear,
    /// Another compiler.
    OtherFamily,
}

/// A compiler as the comparison sees it.
#[derive(Debug, Clone, Copy)]
pub struct Which<'a> {
    pub family: &'a str,
    pub version: Option<&'a str>,
    pub product: Option<&'a str>,
}

/// The dotted numbers a version starts with (`13.3.0` of `13.3.0-6ubuntu2`); none when it doesn't
/// start with one.
fn numbers(v: &str) -> Vec<u32> {
    v.split(|c: char| !(c.is_ascii_digit() || c == '.')).next().unwrap_or("").split('.').map_while(|p| p.parse().ok()).collect()
}

/// Where a family's programs name their own release in an embedded ident, when they have no
/// version switch: the text the release follows.
/// IDO's programs carry SCCS idents (`@(#)$Header: IRIX 5.3:… built 11/03/94 …$`); IDO ships with
/// IRIX and takes its release number.
const IDENTS: &[(&str, &str)] = &[("ido", "$Header: IRIX ")];

/// The longest ident read.
const MAX_IDENT: usize = 160;

/// The release a compiler program names in its own ident, and the ident as found, for a family
/// whose programs have one. Big-endian programs recompiled for a little-endian host keep their
/// strings in byte-swapped 32-bit words, so those are read too.
pub fn ident_version(family: &str, program: &[u8]) -> Option<(String, String)> {
    let marker = IDENTS.iter().find(|(f, _)| *f == family)?.1.as_bytes();
    let swapped: Vec<u8> = program.chunks(4).flat_map(|w| w.iter().rev().copied()).collect();
    [program, swapped.as_slice()].into_iter().find_map(|bytes| {
        let at = bytes.windows(marker.len()).position(|w| w == marker)?;
        let rest = &bytes[at + marker.len()..];
        let version: String = rest.iter().take_while(|b| b.is_ascii_digit() || **b == b'.').map(|b| *b as char).collect();
        let version = version.trim_end_matches('.').to_string();
        if !version.starts_with(|c: char| c.is_ascii_digit()) || numbers(&version).len() < 2 {
            return None;
        }
        // Up to its closing `$`, or the first byte that isn't text.
        let body = &bytes[at + 1..bytes.len().min(at + 1 + MAX_IDENT)];
        let end = match body.iter().position(|b| *b == b'$' || !(b.is_ascii_graphic() || *b == b' ')) {
            Some(e) if body[e] == b'$' => e + 1,
            Some(e) => e,
            None => body.len(),
        };
        let ident = String::from_utf8_lossy(&bytes[at..at + 1 + end]).trim().to_string();
        Some((version, ident))
    })
}

/// Whether `got` is the compiler `want` names.
pub fn same_compiler(want: Which<'_>, got: Which<'_>) -> Sameness {
    if want.family != got.family {
        return Sameness::OtherFamily;
    }
    let (Some(wv), Some(gv)) = (want.version, got.version) else {
        return match (want.product, got.product) {
            (Some(a), Some(b)) if a == b => Sameness::Same,
            _ => Sameness::Unclear,
        };
    };
    if wv == gv {
        return Sameness::Same;
    }
    let (a, b) = (numbers(wv), numbers(gv));
    if a.is_empty() || b.is_empty() {
        return Sameness::Unclear;
    }
    // A version with fewer parts that the other starts with: `16.2` and `16.2.0`.
    let n = a.len().min(b.len());
    if a[..n] == b[..n] {
        // Only when the shorter one isn't cut so short that it names a series (`4` of `4.20`).
        return if n >= 2 { Sameness::Same } else { Sameness::Unclear };
    }
    if a.len() == b.len() {
        return Sameness::OtherVersion;
    }
    match (want.product, got.product) {
        (Some(x), Some(y)) if x == y => Sameness::Same,
        (Some(_), Some(_)) => Sameness::OtherVersion,
        _ => Sameness::Unclear,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An IDO program's ident names its release, read plain or from byte-swapped words; a
    /// family without idents, or text that isn't a release, names nothing.
    #[test]
    fn an_ido_programs_ident_names_its_release_even_byte_swapped() {
        let mut plain = vec![0u8; 13];
        plain.extend_from_slice(b"@(#)$Header: IRIX 6.2:1234 built 01/02/96 at host:/x $   ");
        plain.resize(plain.len().next_multiple_of(4), 0);
        let (v, ident) = ident_version("ido", &plain).unwrap();
        assert_eq!(v, "6.2");
        assert!(ident.contains("built 01/02/96"), "{ident}");
        let swapped: Vec<u8> = plain.chunks(4).flat_map(|w| w.iter().rev().copied()).collect();
        assert_eq!(ident_version("ido", &swapped).map(|x| x.0).as_deref(), Some("6.2"));
        assert_eq!(ident_version("gcc", &plain), None);
        assert_eq!(ident_version("ido", b"$Header: IRIX source tree $"), None);
        assert_eq!(ident_version("ido", b"$Header: IRIX 5"), None, "a series alone isn't a release");
    }

    /// Every family that has a way to get it has programs to find it by, and every download names
    /// a compiler; each family's entries end with one for any version, so nothing is left without
    /// a way.
    #[test]
    fn every_family_can_be_found_and_got() {
        let cat = catalogue().unwrap();
        for g in &cat.get {
            assert!(program(&g.family).is_some(), "{} has no programs", g.family);
            match g.how.as_str() {
                "download" => assert!(g.download.is_some(), "{}", g.name),
                "steps" => assert!(g.steps.is_some() && g.why.is_some(), "{}", g.name),
                other => panic!("{other} isn't a way to get a compiler"),
            }
        }
        for p in &cat.program {
            assert!(how_to_get(&p.family, None).iter().any(|g| g.versions.is_empty()), "{} has no way to get it for any version", p.family);
        }
    }

    /// A banner's version, as each compiler prints it.
    #[test]
    fn each_compilers_banner_gives_its_version() {
        let v = |f: &str, t: &str| version_from_banner(f, t);
        assert_eq!(v("msvc", "Microsoft (R) C/C++ Optimizing Compiler Version 19.29.30139 for x86\nCopyright"), Some("19.29.30139".into()));
        assert_eq!(v("gcc", "gcc.exe (Rev7, Built by MSYS2 project) 16.2.0\nCopyright (C) 2026"), Some("16.2.0".into()));
        assert_eq!(v("gcc", "gcc-13 (Ubuntu 13.3.0-6ubuntu2~24.04) 13.3.0\n"), Some("13.3.0".into()));
        assert_eq!(v("clang", "clang version 23.1.5 (https://github.com/msys2/MINGW-packages efc96b)\nTarget: x86_64"), Some("23.1.5".into()));
        assert_eq!(v("clang", "Ubuntu clang version 18.1.3 (1ubuntu1)\n"), Some("18.1.3".into()));
        assert_eq!(v("agbcc", "GNU C version 2.9-arm-000512 (thumb-elf) compiled by GNU C version 13.3.0.\n"), Some("2.9-arm-000512".into()));
        assert_eq!(
            v("codewarrior", "Metrowerks C/C++ Compiler for Embedded PowerPC.\nVersion 2.3.3 build 163\nRuntime Built: Apr 23 2001"),
            Some("2.3.3 build 163".into())
        );
        assert_eq!(v("gcc", "gcc: fatal error: no input files"), None);
        assert_eq!(v("msvc", ""), None);
    }

    /// Versioned and cross compilers are found by their names; wrappers and other tools aren't.
    #[test]
    fn a_compilers_name_carries_its_version_and_target() {
        assert_eq!(name_is("gcc", "gcc", true), Some(None));
        assert_eq!(name_is("gcc", "gcc-13", true), Some(None));
        assert_eq!(name_is("gcc", "mips-linux-gnu-gcc-12", true), Some(Some("mips-linux-gnu".into())));
        assert_eq!(name_is("gcc", "x86_64-w64-mingw32-gcc.exe", true), Some(Some("x86_64-w64-mingw32".into())));
        assert_eq!(name_is("gcc", "c89-gcc", true), None);
        assert_eq!(name_is("gcc", "gcc-ar-13", true), None);
        assert_eq!(name_is("gcc", "gcc-nm", true), None);
        assert_eq!(name_is("msvc", "CL.EXE", true), Some(None));
        assert_eq!(name_is("msvc", "cl-19.exe", true), None);
        assert_eq!(name_is("ido", "cc", true), None, "a cc on PATH isn't taken for IDO");
        assert_eq!(name_is("ido", "cc", false), Some(None));
    }

    /// Versions written the same way are compared; written differently, only a compile can tell.
    #[test]
    fn the_same_compiler_is_told_from_another_version_and_an_unclear_one() {
        let w = |family, version, product| Which { family, version, product };
        use Sameness::*;
        assert_eq!(same_compiler(w("gcc", Some("13.3.0"), None), w("gcc", Some("13.3.0"), None)), Same);
        assert_eq!(same_compiler(w("gcc", Some("16.2"), None), w("gcc", Some("16.2.0"), None)), Same);
        assert_eq!(same_compiler(w("gcc", Some("12.4.0"), None), w("gcc", Some("13.3.0"), None)), OtherVersion);
        assert_eq!(same_compiler(w("clang", Some("23.1.5"), None), w("clang", Some("23.1.7"), None)), OtherVersion);
        assert_eq!(same_compiler(w("clang", Some("23.1.5"), None), w("gcc", Some("23.1.5"), None)), OtherFamily);
        // A linker's version (4.20) against a compiler's banner (10.20.6166).
        assert_eq!(same_compiler(w("msvc", Some("4.20"), Some("Visual C++ 4.2")), w("msvc", Some("10.20.6166"), None)), Unclear);
        // An object's internal version against the banner's.
        assert_eq!(same_compiler(w("codewarrior", Some("2.3.0.1"), None), w("codewarrior", Some("2.3.3 build 163"), None)), Unclear);
        assert_eq!(same_compiler(w("msvc", Some("19.29.30139"), None), w("msvc", Some("19.38.33134"), None)), OtherVersion);
        assert_eq!(same_compiler(w("ido", None, None), w("ido", None, None)), Unclear);
        assert_eq!(same_compiler(w("msvc", Some("4"), None), w("msvc", Some("4.20"), None)), Unclear);
    }

    #[test]
    fn a_microsoft_compilers_version_names_its_release() {
        assert_eq!(msvc_product("19.29.30139").as_deref(), Some("Visual Studio 2019 16.11"));
        assert_eq!(msvc_product("19.38.33134").as_deref(), Some("Visual Studio 2022 17.8"));
        assert_eq!(msvc_product("10.20.6166"), None);
        assert_eq!(msvc_product("nonsense"), None);
    }

    /// The download for a version comes before the steps for any version; a version the catalogue
    /// has no download for gets only the steps.
    #[test]
    fn a_pinned_version_is_offered_before_the_steps() {
        let got: Vec<&str> = how_to_get("clang", Some("23.1.5")).iter().map(|g| g.how.as_str()).collect();
        assert_eq!(got, ["download", "steps"]);
        let got: Vec<&str> = how_to_get("clang", Some("18.1.3")).iter().map(|g| g.how.as_str()).collect();
        assert_eq!(got, ["steps"]);
        // Visual C++ 4.20 gets the steps for the discs it came on first, then the general ones.
        let old: Vec<&str> = how_to_get("msvc", Some("4.20")).iter().map(|g| g.name.as_str()).collect();
        assert_eq!(old, ["Microsoft Visual C++ 4.x to 6.0", "Microsoft Visual C++ (before Visual Studio 2015)"]);
        assert_eq!(how_to_get("msvc", Some("19.29.30139")).len(), 2);
        assert!(how_to_get("pascal", None).is_empty());
    }
}

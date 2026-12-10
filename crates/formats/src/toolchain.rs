//! Which compiler (and linker) built a program, and which version, from the tells it carries: a
//! PE's Rich header and linker version, an ELF's `.comment`, DWARF's producer, CodeWarrior's
//! object comment, ident and runtime strings, sections only one family writes, and how functions
//! start. The tells and what they point to are a typed catalogue (`toolchains.toml`); every
//! answer lists the tells it rests on and says how sure it is.

use crate::binary::{Binary, Format, SymbolKind};
use crate::find_bytes;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::OnceLock;

#[path = "toolchain_entry.rs"]
pub mod entry;
#[path = "toolchain_flags.rs"]
pub mod flags;
#[path = "toolchain_setup.rs"]
pub mod setup;

/// How far into the file string searches look.
const SCAN_LIMIT: usize = 48 << 20;
/// Most ident strings collected from one file.
const MAX_IDENTS: usize = 256;
/// Most function starts looked at for a prologue idiom.
const MAX_STARTS: usize = 2_000;
/// Fewest function starts a prologue idiom is judged on.
const MIN_STARTS: usize = 10;

/// The catalogue, as `toolchains.toml` writes it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Catalogue {
    pub version: u32,
    pub msvc_linker: Vec<MsvcLinker>,
    pub rich_product: Vec<RichProduct>,
    pub msvc_build: Vec<MsvcBuild>,
    pub ident: Vec<Ident>,
    pub runtime: Vec<Runtime>,
    pub codewarrior: Vec<CodeWarrior>,
    pub section: Vec<SectionTell>,
    pub prologue: Vec<Prologue>,
    pub hint: Vec<HintTell>,
    pub optimisation: Vec<OptLevels>,
    pub isa_insn: Vec<IsaInsn>,
    pub exception: Vec<ExceptionTell>,
    pub program: Vec<setup::CompilerProgram>,
    pub get: Vec<setup::GetCompiler>,
    pub usual: Vec<Usual>,
    pub toolchain: Vec<entry::Entry>,
}

/// The compilers usually used for a processor's code, most usual first (a guess for a file that
/// names none).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Usual {
    pub processors: Vec<String>,
    /// `pe` or `elf`: only for files of that kind.
    #[serde(default)]
    pub format: Option<String>,
    /// Only for a raw image whose first byte loads here.
    #[serde(default)]
    pub base: Option<u64>,
    pub families: Vec<String>,
    pub why: String,
}

/// The most specific `usual` entry that fits code for `processor` (an [`crate::binary::Arch`]
/// name) in a file of `format`, loaded at `base` when it is a raw image: one that names the base,
/// then one that names the format, then one for the processor alone.
pub fn usual<'a>(cat: &'a Catalogue, processor: &str, format: Option<Format>, base: Option<u64>) -> Option<&'a Usual> {
    let kind = match format {
        Some(Format::Pe | Format::Coff) => Some("pe"),
        Some(Format::Elf) => Some("elf"),
        _ => None,
    };
    cat.usual
        .iter()
        .rev()
        .filter(|u| u.processors.iter().any(|p| p == processor))
        .filter(|u| u.base.is_none_or(|b| Some(b) == base))
        .filter(|u| u.format.as_deref().is_none_or(|f| Some(f) == kind))
        .max_by_key(|u| (u.base.is_some(), u.format.is_some()))
}

/// A compiler family's optimisation switches, and which levels make tail calls and align
/// function starts ([`flags`]).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OptLevels {
    pub families: Vec<String>,
    pub none: String,
    #[serde(default)]
    pub light: Option<String>,
    pub speed: String,
    #[serde(default)]
    pub size: Option<String>,
    /// Levels (`light`, `speed`, `size`) that turn tail calls on.
    pub tail_calls_at: Vec<String>,
    /// Processors (`x86`, `x86_64`) where only `speed` aligns function starts to 16 bytes.
    pub aligned_at_speed: Vec<String>,
}

/// Instructions that need a later instruction-set level.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IsaInsn {
    pub arch: String,
    pub level: String,
    /// Higher is later.
    pub rank: u8,
    pub mnemonics: Vec<String>,
}

/// What an exception or unwinding model leaves in a program: a section, or a symbol or import.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExceptionTell {
    #[serde(default)]
    pub symbol: Option<String>,
    #[serde(default)]
    pub section: Option<String>,
    pub answer: String,
    pub flag: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MsvcLinker {
    /// `major.minor` as the optional header has it; `14.2` covers 14.20 to 14.29.
    pub version: String,
    pub product: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RichProduct {
    pub ids: Vec<u16>,
    /// import, linker, converter, resource, assembler, c, cpp, export
    pub kind: String,
    pub name: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MsvcBuild {
    /// First and last build number.
    pub builds: [u16; 2],
    pub product: String,
    /// The tool's `major.minor` (cl 19.29, link 5.10).
    pub tool_version: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ident {
    /// The text, with `{version}` for a version number and `{vendor}`/`{std}` for words skipped.
    pub pattern: String,
    pub compiler: String,
    pub name: String,
    /// A fixed version, for a pattern without `{version}`.
    #[serde(default)]
    pub version: Option<String>,
    /// Names the linker, not the compiler.
    #[serde(default)]
    pub linker: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Runtime {
    pub pattern: String,
    pub compiler: String,
    pub name: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeWarrior {
    pub internal: String,
    pub name: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SectionTell {
    pub name: String,
    pub compiler: String,
    pub name_shown: String,
}

/// A language toolchain [`crate::hints::detect`] recognises.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HintTell {
    /// The hint's id (`go`, `rust`).
    pub id: String,
    pub compiler: String,
    pub name: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Prologue {
    /// Hex.
    pub bytes: String,
    pub compiler: String,
    pub name: String,
    /// The processor family it applies to (`x86`).
    pub arch: String,
}

/// The built-in catalogue (parsed once; a test checks it parses).
pub fn catalogue() -> Result<&'static Catalogue, String> {
    static CAT: OnceLock<Result<Catalogue, String>> = OnceLock::new();
    CAT.get_or_init(|| toml::from_str(include_str!("toolchains.toml")).map_err(|e| format!("the toolchain catalogue doesn't parse: {e}")))
        .as_ref()
        .map_err(Clone::clone)
}

/// One thing in the program that points at a toolchain.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Tell {
    /// rich_header, linker_version, comment, dwarf_producer, ident_string, runtime_string,
    /// codewarrior_comment, language_hint, section, prologue
    pub kind: &'static str,
    /// What was found, as found.
    pub found: String,
    /// The compiler family it points to (`msvc`, `gcc`, `clang`, …).
    pub points_to: String,
    /// strong (a structure the toolchain writes) or weak (a string or habit another could share).
    pub strength: &'static str,
}

/// A compiler or linker named from the tells.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Named {
    /// `msvc`, `gcc`, `clang`, `agbcc`, `codewarrior`, `ido`, `rustc`, `lld`, …
    pub family: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// The release it ships in (`Visual Studio 2019 16.11`), when the catalogue knows it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// high (a structure that names the exact build), medium (the family for sure, the version
    /// from a weaker tell), low (a habit or a borrowed string).
    pub confidence: &'static str,
    /// Indexes into [`Toolchain::tells`].
    pub because: Vec<usize>,
}

/// What built a program.
#[derive(Debug, Clone, PartialEq, Serialize, Default)]
pub struct Toolchain {
    /// `None`: no tell names one.
    pub compiler: Option<Named>,
    pub linker: Option<Named>,
    /// Every tell found, strongest first as found.
    pub tells: Vec<Tell>,
    /// Other compilers the tells point to (libraries built with another, borrowed strings).
    pub others: Vec<Named>,
    /// When `compiler` is `None`, why.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unknown_because: Option<String>,
    /// What the program's code is, when it isn't machine code or its header says (a .NET
    /// assembly's IL, a VB program's P-code).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<entry::Code>,
    /// When the compiler has no catalogue entry (or none is named): why a matching build can't
    /// rebuild it yet.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_matched_yet: Option<String>,
}

/// A compiler as tells group it: family, name and version.
type Key = (String, String, Option<String>);

fn tell(kind: &'static str, found: impl Into<String>, points_to: &str, strength: &'static str) -> Tell {
    Tell { kind, found: found.into(), points_to: points_to.into(), strength }
}

/// Match `pattern` (with `{version}`, `{vendor}` and `{std}` holes) against the start of `text`;
/// the version it holds when it matches.
fn match_pattern(pattern: &str, text: &str) -> Option<Option<String>> {
    let mut rest = text;
    let mut version = None;
    let mut parts = pattern.split('{').peekable();
    let head = parts.next()?;
    rest = rest.strip_prefix(head)?;
    for part in parts {
        let (hole, lit) = part.split_once('}')?;
        let taken = match hole {
            // A version: digits, dots, and a vendor suffix (2.9-arm-000512, 13.3.0).
            "version" => rest.find(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')).unwrap_or(rest.len()),
            // Words in brackets up to the literal that follows.
            "vendor" => rest.find(lit.chars().next().unwrap_or(')')).unwrap_or(rest.len()),
            // A language standard right after the name (`GNU C17`, `GNU C++14`): digits only.
            "std" => rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len()),
            _ => return None,
        };
        let (got, after) = rest.split_at(taken);
        if hole == "version" {
            if !got.starts_with(|c: char| c.is_ascii_digit()) {
                return None;
            }
            version = Some(got.trim_end_matches(['.', '-']).to_string());
        }
        rest = after.strip_prefix(lit)?;
    }
    Some(version)
}

/// The NUL-separated strings of an ELF's `.comment`.
fn comment_strings(b: &Binary, data: &[u8]) -> Vec<String> {
    let Some(s) = b.sections.iter().find(|s| s.name == ".comment") else { return Vec::new() };
    let Some(off) = s.file_offset.and_then(|o| usize::try_from(o).ok()) else { return Vec::new() };
    let len = usize::try_from(s.file_size).unwrap_or(0).min(1 << 20);
    let Some(bytes) = data.get(off..off.saturating_add(len).min(data.len())) else { return Vec::new() };
    if bytes.starts_with(b"CodeWarrior") {
        return Vec::new();
    }
    bytes.split(|&c| c == 0).filter(|s| !s.is_empty()).take(MAX_IDENTS).map(|s| String::from_utf8_lossy(s).into_owned()).collect()
}

/// The version CodeWarrior wrote at the start of `.comment` (`CodeWarrior`, a format byte, then
/// four version bytes).
fn codewarrior_version(b: &Binary, data: &[u8]) -> Option<String> {
    let s = b.sections.iter().find(|s| s.name == ".comment")?;
    let off = usize::try_from(s.file_offset?).ok()?;
    let bytes = data.get(off..off.checked_add(16)?)?;
    let rest = bytes.strip_prefix(b"CodeWarrior")?;
    let v = rest.get(1..5)?;
    Some(format!("{}.{}.{}.{}", v[0], v[1], v[2], v[3]))
}

/// Up to [`MAX_IDENTS`] strings starting with `prefix` anywhere in the file, to their NUL.
fn strings_starting(data: &[u8], prefix: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut at = 0;
    let limit = data.len().min(SCAN_LIMIT);
    while out.len() < MAX_IDENTS {
        let Some(hay) = data.get(at..limit) else { break };
        let Some(i) = find_bytes(hay, prefix, hay.len()) else { break };
        let start = at + i;
        let end = data[start..limit].iter().take(200).position(|&c| c == 0 || c == b'\n').map_or(start + 200.min(limit - start), |p| start + p);
        out.push(String::from_utf8_lossy(&data[start..end]).into_owned());
        at = end.max(start + 1);
    }
    out
}

fn rich_kind(cat: &Catalogue, id: u16) -> Option<&RichProduct> {
    cat.rich_product.iter().find(|p| p.ids.contains(&id))
}

/// The release a Rich entry's build comes from. Ids from 0x100 on are Visual Studio 2015 and later
/// (cl 19.xx), whose build numbers older releases also used, so each looks only at its own era.
fn msvc_build(cat: &Catalogue, id: u16, build: u16) -> Option<&MsvcBuild> {
    let modern = id >= 0x100;
    cat.msvc_build.iter().find(|b| b.tool_version.starts_with("19.") == modern && (b.builds[0]..=b.builds[1]).contains(&build))
}

fn msvc_linker_product(cat: &Catalogue, major: u8, minor: u8) -> Option<&MsvcLinker> {
    let exact = format!("{major}.{minor}");
    let exact_padded = format!("{major}.{minor:02}");
    let decade = format!("{major}.{}", minor / 10);
    cat.msvc_linker
        .iter()
        .find(|l| l.version == exact || l.version == exact_padded)
        .or_else(|| if major >= 14 { cat.msvc_linker.iter().find(|l| l.version == decade) } else { None })
}

/// Names the compiler and linker that built `b` (`data` is its file). `producers` are the
/// DWARF compile units' producers ([`crate::debuginfo::dwarf_producers`]), when it has DWARF.
pub fn identify(b: &Binary, data: &[u8], producers: &[String]) -> Result<Toolchain, String> {
    let cat = catalogue()?;
    let mut out = Toolchain::default();
    // Candidates by family: (rank, Named). Lower rank wins; the rest become `others`.
    let mut candidates: Vec<(u8, Named)> = Vec::new();
    let add_tell = |out: &mut Toolchain, t: Tell| -> usize {
        out.tells.push(t);
        out.tells.len() - 1
    };

    // DWARF producers name each compile unit's compiler: the program's own code.
    let mut by_producer: BTreeMap<Key, Vec<usize>> = BTreeMap::new();
    for p in producers.iter().take(MAX_IDENTS) {
        if let Some((ident, version)) =
            cat.ident.iter().filter(|i| !i.linker).find_map(|i| match_pattern(&i.pattern, p).map(|v| (i, v.or_else(|| i.version.clone()))))
        {
            let t = add_tell(&mut out, tell("dwarf_producer", p.clone(), &ident.compiler, "strong"));
            by_producer.entry((ident.compiler.clone(), ident.name.clone(), version)).or_default().push(t);
        }
    }
    if let Some(((family, name, version), because)) = by_producer.into_iter().max_by_key(|(_, v)| v.len()) {
        candidates.push((0, Named { family, name, version, product: None, confidence: "high", because }));
    }

    // A header only one toolchain writes: a .NET assembly's CLI header, the VB runtime's header,
    // a class file or dex. It names the compiler over a linker's habits (a VB6 program carries
    // Microsoft's Rich header from VB6's C2 and link, a .NET assembly a linker version).
    if let Some((code, family)) = entry::code_of(data) {
        out.code = Some(code);
        let (found, name) = match family {
            "vb6" => (
                if code == entry::Code::VbPcode {
                    "the VB runtime's header (VB5!): a P-code project"
                } else {
                    "the VB runtime's header (VB5!): a native-code project"
                },
                "Visual Basic 5 or 6",
            ),
            "csc" => ("a .NET CLI header: the program is IL", "a .NET compiler (C# or Visual Basic .NET)"),
            "d8" => ("a dex file", "Android's dex compiler"),
            _ => ("a Java class file or jar", "a Java bytecode compiler"),
        };
        let t = add_tell(&mut out, tell("code_header", found, family, "strong"));
        candidates.push((0, Named { family: family.into(), name: name.into(), version: None, product: None, confidence: "high", because: vec![t] }));
    }

    // CodeWarrior's object comment.
    if let Some(internal) = codewarrior_version(b, data) {
        let t = add_tell(&mut out, tell("codewarrior_comment", format!("CodeWarrior, version {internal}"), "codewarrior", "strong"));
        let known = cat.codewarrior.iter().find(|c| c.internal == internal);
        candidates.push((
            1,
            Named {
                family: "codewarrior".into(),
                name: "Metrowerks CodeWarrior".into(),
                version: Some(internal),
                product: known.map(|k| k.name.clone()),
                confidence: if known.is_some() { "high" } else { "medium" },
                because: vec![t],
            },
        ));
    }

    // A PE: the Rich header and the linker version.
    if b.format == Format::Pe
        && let Ok(h) = crate::pe::headers(data)
    {
        let (major, minor) = h.linker;
        let rich = crate::pe::rich_header(data, h.pe_offset).unwrap_or_default();
        let linker_product = msvc_linker_product(cat, major, minor);
        let lt = add_tell(
            &mut out,
            tell(
                "linker_version",
                format!("linker version {major}.{minor:02}"),
                if rich.is_empty() && linker_product.is_none() { "unknown" } else { "msvc" },
                "weak",
            ),
        );
        if !rich.is_empty() {
            let listed: Vec<String> = rich
                .iter()
                .filter(|(id, _, _)| *id > 1)
                .map(|(id, build, count)| format!("{} build {build} ×{count}", rich_kind(cat, *id).map_or_else(|| format!("tool {id:#x}"), |p| p.name.clone())))
                .collect();
            let rt = add_tell(&mut out, tell("rich_header", format!("Rich header: {}", listed.join(", ")), "msvc", "strong"));
            // The linker that made the file is the one whose build is the header's linker version; the
            // others counted are the linkers (lib.exe) the libraries it took in were made with.
            let linkers: Vec<(u16, u16)> =
                rich.iter().filter(|(id, _, _)| rich_kind(cat, *id).is_some_and(|p| p.kind == "linker")).map(|e| (e.0, e.1)).collect();
            let header_version = format!("{major}.{minor:02}");
            let linker_entry = linkers
                .iter()
                .copied()
                .find(|&(id, bld)| msvc_build(cat, id, bld).is_some_and(|k| k.tool_version == header_version))
                .or_else(|| linkers.iter().copied().max_by_key(|e| e.1));
            let linker_build = linker_entry.map(|e| e.1);
            let compilers: Vec<(u16, u16, u32)> = rich
                .iter()
                .copied()
                .filter(|(id, _, _)| rich_kind(cat, *id).is_some_and(|p| matches!(p.kind.as_str(), "c" | "cpp" | "ltcg" | "pogo")))
                .collect();
            // The program's own code: compiled by the build the linker is from, else the build
            // with the most objects (static runtime libraries come prebuilt by older ones).
            let own = compilers.iter().filter(|c| Some(c.1) == linker_build).max_by_key(|c| c.2).or_else(|| compilers.iter().max_by_key(|c| c.2));
            if let Some(&(id, build, _)) = own {
                let known = msvc_build(cat, id, build);
                let version = match known {
                    Some(k) => Some(format!("{}.{build}", k.tool_version)),
                    None if major >= 14 => Some(format!("19.{minor:02}.{build}")),
                    None => None,
                };
                let product = known.map(|k| k.product.clone()).or_else(|| linker_product.map(|l| l.product.clone()));
                candidates.push((
                    2,
                    Named {
                        family: "msvc".into(),
                        name: "Microsoft Visual C++".into(),
                        version,
                        product,
                        confidence: if known.is_some() { "high" } else { "medium" },
                        because: vec![rt, lt],
                    },
                ));
            } else {
                // Microsoft's linker, but no compiler it knows: a program in another language, or
                // a compiler id the catalogue doesn't list.
                candidates.push((
                    8,
                    Named {
                        family: "msvc".into(),
                        name: "Microsoft tools (the compiler isn't one the catalogue lists)".into(),
                        version: None,
                        product: linker_product.map(|l| l.product.clone()),
                        confidence: "low",
                        because: vec![rt],
                    },
                ));
            }
            out.linker = Some(Named {
                family: "msvc".into(),
                name: "Microsoft linker".into(),
                version: Some(match linker_build {
                    Some(bld) => format!("{major}.{minor:02}.{bld}"),
                    None => format!("{major}.{minor:02}"),
                }),
                product: linker_entry
                    .and_then(|(lid, bld)| msvc_build(cat, lid, bld))
                    .map(|k| k.product.clone())
                    .or_else(|| linker_product.map(|l| l.product.clone())),
                confidence: "high",
                because: vec![rt, lt],
            });
        } else if let Some(lp) = linker_product
            && major < 14
        {
            // Before the Rich header (Visual C++ 5.0 SP3 and earlier) the linker version is the
            // tell; Microsoft's runtime strings say it was Microsoft's linker.
            let runtime = cat.runtime.iter().filter(|r| r.compiler == "msvc").find(|r| find_bytes(data, r.pattern.as_bytes(), SCAN_LIMIT).is_some());
            let mut because = vec![lt];
            if let Some(r) = runtime {
                because.push(add_tell(&mut out, tell("runtime_string", r.pattern.clone(), "msvc", "weak")));
            }
            let sure = runtime.is_some();
            candidates.push((
                3,
                Named {
                    family: "msvc".into(),
                    name: "Microsoft Visual C++".into(),
                    version: Some(format!("{major}.{minor:02}")),
                    product: Some(lp.product.clone()),
                    confidence: if sure { "medium" } else { "low" },
                    because: because.clone(),
                },
            ));
            out.linker = Some(Named {
                family: "msvc".into(),
                name: "Microsoft linker".into(),
                version: Some(format!("{major}.{minor:02}")),
                product: Some(lp.product.clone()),
                confidence: if sure { "medium" } else { "low" },
                because,
            });
        }
    }

    // Ident strings: an ELF's .comment (every object's compiler, and the linker), or ident strings
    // a PE's GCC runtime objects keep in its data.
    let mut idents: Vec<(String, &'static str)> = comment_strings(b, data).into_iter().map(|s| (s, "comment")).collect();
    if b.format == Format::Pe || idents.is_empty() {
        for prefix in [&b"GCC: ("[..], b"clang version ", b"rustc version "] {
            idents.extend(strings_starting(data, prefix).into_iter().map(|s| (s, "ident_string")));
        }
    }
    let mut by_ident: BTreeMap<Key, (Vec<usize>, &'static str)> = BTreeMap::new();
    for (text, kind) in &idents {
        let Some((ident, version)) = cat.ident.iter().find_map(|i| match_pattern(&i.pattern, text).map(|v| (i, v.or_else(|| i.version.clone())))) else {
            continue;
        };
        let t = add_tell(&mut out, tell(kind, text.clone(), &ident.compiler, if *kind == "comment" { "strong" } else { "weak" }));
        if ident.linker {
            if out.linker.is_none() {
                out.linker =
                    Some(Named { family: ident.compiler.clone(), name: ident.name.clone(), version, product: None, confidence: "high", because: vec![t] });
            }
            continue;
        }
        by_ident.entry((ident.compiler.clone(), ident.name.clone(), version)).or_insert((Vec::new(), kind)).0.push(t);
    }
    for ((family, name, version), (because, kind)) in by_ident {
        // An ELF's .comment gathers every object's compiler: the start-up objects' GCC is in a
        // Clang program's too, so Clang (and rustc) come before GCC.
        let rank = match (kind, family.as_str()) {
            ("comment", "clang" | "rustc") => 4,
            ("comment", _) => 5,
            (_, "rustc") => 6,
            _ => 7,
        };
        let confidence = if kind == "comment" { "high" } else { "medium" };
        let family = if b.format == Format::Pe && family == "gcc" { "gcc".to_string() } else { family };
        let name = if b.format == Format::Pe && name == "GCC" { "MinGW GCC".to_string() } else { name };
        candidates.push((rank, Named { family, name, version, product: None, confidence, because }));
    }

    // Language toolchains `formats::hints` recognises: Go's build-info block names its exact
    // version; a runtime symbol or string names only the language.
    for h in crate::hints::detect(b, data) {
        let Some(entry) = cat.hint.iter().find(|e| e.id == h.id) else { continue };
        let version = h.label.split_once('(').and_then(|(_, v)| v.strip_suffix(')')).map(|v| v.strip_prefix("go").unwrap_or(v).to_string());
        let t = add_tell(&mut out, tell("language_hint", format!("{}: {}", h.label, h.evidence), &entry.compiler, h.strength));
        if candidates.iter().any(|(_, n)| n.family == entry.compiler) {
            continue;
        }
        let (rank, confidence) = match (h.strength, version.is_some()) {
            ("strong", true) => (2, "high"),
            ("strong", false) => (6, "medium"),
            _ => (9, "low"),
        };
        candidates.push((rank, Named { family: entry.compiler.clone(), name: entry.name.clone(), version, product: None, confidence, because: vec![t] }));
    }

    // Runtime strings (weak): only when nothing stronger named a compiler.
    if candidates.is_empty() {
        for r in &cat.runtime {
            if find_bytes(data, r.pattern.as_bytes(), SCAN_LIMIT).is_some() {
                let t = add_tell(&mut out, tell("runtime_string", r.pattern.clone(), &r.compiler, "weak"));
                candidates
                    .push((9, Named { family: r.compiler.clone(), name: r.name.clone(), version: None, product: None, confidence: "low", because: vec![t] }));
            }
        }
    }

    // Sections only one family writes.
    for s in &cat.section {
        if b.sections.iter().any(|x| x.name == s.name) {
            let t = add_tell(&mut out, tell("section", format!("section {}", s.name), &s.compiler, "weak"));
            candidates.push((
                10,
                Named { family: s.compiler.clone(), name: s.name_shown.clone(), version: None, product: None, confidence: "low", because: vec![t] },
            ));
        }
    }

    // How functions start.
    let starts: Vec<u64> = b.symbols.iter().filter(|s| s.defined && s.kind == SymbolKind::Function && s.addr != 0).map(|s| s.addr).take(MAX_STARTS).collect();
    if starts.len() >= MIN_STARTS {
        for p in cat.prologue.iter().filter(|p| b.arch.name().starts_with(&p.arch)) {
            let Some(want) = unhex(&p.bytes) else { continue };
            let hits = starts.iter().filter(|&&a| b.read(data, a, want.len()) == Some(&want[..])).count();
            if hits * 2 >= starts.len() {
                let t = add_tell(&mut out, tell("prologue", format!("{hits} of {} functions start {}", starts.len(), p.bytes), &p.compiler, "weak"));
                candidates
                    .push((11, Named { family: p.compiler.clone(), name: p.name.clone(), version: None, product: None, confidence: "low", because: vec![t] }));
            }
        }
    }

    candidates.sort_by_key(|(rank, _)| *rank);
    let mut it = candidates.into_iter().map(|(_, n)| n);
    out.compiler = it.next();
    out.others = it.filter(|n| out.compiler.as_ref().is_none_or(|c| c.family != n.family || c.version != n.version)).collect();
    if out.compiler.is_none() {
        out.unknown_because = Some(if out.tells.is_empty() {
            "nothing in it names a compiler: no Rich header, .comment, debug information, ident or runtime strings the catalogue knows".into()
        } else {
            "its tells name a linker but no compiler".into()
        });
    }
    out.not_matched_yet = entry::matchable(out.compiler.as_ref().map(|c| c.family.as_str())).err();
    Ok(out)
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use object::write::{Object as WObject, StandardSection, Symbol, SymbolSection};
    use object::{Architecture, BinaryFormat, Endianness, SectionKind, SymbolFlags, SymbolKind as WKind, SymbolScope};

    /// A small ELF (an object) whose `.comment` holds `comment`, with one function.
    fn elf_with_comment(arch: Architecture, endian: Endianness, comment: &[u8]) -> Vec<u8> {
        let mut o = WObject::new(BinaryFormat::Elf, arch, endian);
        let text = o.section_id(StandardSection::Text);
        let at = o.append_section_data(text, &[0x90; 16], 4);
        o.add_symbol(Symbol {
            name: b"main".to_vec(),
            value: at,
            size: 16,
            kind: WKind::Text,
            scope: SymbolScope::Linkage,
            weak: false,
            section: SymbolSection::Section(text),
            flags: SymbolFlags::None,
        });
        let c = o.add_section(Vec::new(), b".comment".to_vec(), SectionKind::OtherString);
        o.append_section_data(c, comment, 1);
        o.write().unwrap()
    }

    fn identify_bytes(bytes: &[u8], producers: &[String]) -> Toolchain {
        let b = crate::binary::parse_binary(bytes).unwrap();
        identify(&b, bytes, producers).unwrap()
    }

    #[test]
    fn a_vb_programs_own_header_names_its_compiler_over_microsofts_linker_and_its_code() {
        for (native, code) in [(true, entry::Code::Native), (false, entry::Code::VbPcode)] {
            let t = identify_bytes(&crate::vb6::tests::vb_image(native), &[]);
            assert_eq!(t.compiler.as_ref().map(|c| c.family.as_str()), Some("vb6"));
            assert_eq!(t.code, Some(code));
            assert!(t.not_matched_yet.is_none());
        }
    }

    #[test]
    fn a_compiler_with_no_entry_is_named_and_said_to_be_not_matched_yet() {
        let t = identify_bytes(&elf_with_comment(Architecture::X86_64, Endianness::Little, b"rustc version 1.80.0 "), &[]);
        assert!(t.not_matched_yet.is_none(), "rustc has an entry");
        let none = identify_bytes(&elf_with_comment(Architecture::X86_64, Endianness::Little, b" "), &[]);
        assert!(none.compiler.is_none() && none.not_matched_yet.is_some());
    }

    #[test]
    fn the_catalogue_parses_and_its_build_ranges_are_ordered() {
        let cat = catalogue().unwrap();
        assert!(cat.msvc_build.iter().all(|b| b.builds[0] <= b.builds[1]));
        // A Rich product id is one kind of tool only.
        let mut ids: Vec<u16> = cat.rich_product.iter().flat_map(|p| p.ids.iter().copied()).collect();
        let n = ids.len();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), n, "a Rich product id is listed twice");
        assert!(cat.prologue.iter().all(|p| unhex(&p.bytes).is_some()));
    }

    /// A raw image's load address and a file's kind narrow the guess; code nothing fits gets none.
    #[test]
    fn the_usual_compiler_guess_takes_the_most_specific_entry() {
        let cat = catalogue().unwrap();
        let first = |p: &str, f: Option<Format>, b: Option<u64>| usual(cat, p, f, b).and_then(|u| u.families.first().cloned());
        let cartridge = first("arm", None, Some(0x800_0000));
        let elsewhere = first("arm", None, Some(0x1000));
        assert!(cartridge.is_some() && elsewhere.is_some() && cartridge != elsewhere);
        let windows = first("x86", Some(Format::Pe), None);
        let linux = first("x86", Some(Format::Elf), None);
        assert!(windows.is_some() && linux.is_some() && windows != linux);
        assert_eq!(first("other", None, None), None);
        // Every family guessed is one the catalogue can set up.
        assert!(cat.usual.iter().flat_map(|u| &u.families).all(|f| cat.get.iter().any(|g| &g.family == f)));
    }

    #[test]
    fn a_pattern_takes_the_version_and_skips_the_vendor() {
        assert_eq!(match_pattern("GCC: ({vendor}) {version}", "GCC: (Ubuntu 12.4.0-2ubuntu1~24.04) 12.4.0"), Some(Some("12.4.0".into())));
        assert_eq!(match_pattern("GNU C{std} {version}", "GNU C17 13.2.0 -mtune=generic -O2"), Some(Some("13.2.0".into())));
        assert_eq!(match_pattern("clang version {version}", "Apple clang version 15.0.0"), None);
        assert_eq!(match_pattern("clang version {version}", "clang version x"), None);
        // Holes at the very end, or text cut short, never panic.
        for text in ["", "GCC: (", "GCC: (x", "GCC: (x) ", "GNU C", "GNU C++"] {
            let _ = match_pattern("GCC: ({vendor}) {version}", text);
            let _ = match_pattern("GNU C{std} {version}", text);
        }
    }

    #[test]
    fn a_clang_program_is_clang_though_its_startup_objects_say_gcc() {
        let elf = elf_with_comment(
            Architecture::X86_64,
            Endianness::Little,
            b"\0GCC: (Ubuntu 12.4.0-2ubuntu1~24.04) 12.4.0\0Linker: LLD 23.1.5 (https://example.invalid abc)\0clang version 23.1.5 (https://example.invalid abc)\0",
        );
        let t = identify_bytes(&elf, &[]);
        let c = t.compiler.unwrap();
        assert_eq!((c.family.as_str(), c.version.as_deref(), c.confidence), ("clang", Some("23.1.5"), "high"));
        assert_eq!(t.linker.unwrap().family, "lld");
        assert!(t.others.iter().any(|o| o.family == "gcc"), "GCC is kept as another compiler it points to");
        // Without clang's string, GCC.
        let gcc = elf_with_comment(Architecture::X86_64, Endianness::Little, b"\0GCC: (GNU) 13.3.0\0");
        assert_eq!(identify_bytes(&gcc, &[]).compiler.unwrap().version.as_deref(), Some("13.3.0"));
    }

    #[test]
    fn a_dwarf_producer_names_the_compiler_over_the_comment() {
        let elf = elf_with_comment(Architecture::Arm, Endianness::Little, b"\0GCC: (GNU) 13.3.0\0");
        let t = identify_bytes(&elf, &["GNU C 2.9-arm-000512".into(), "GNU C 2.9-arm-000512".into()]);
        let c = t.compiler.unwrap();
        assert_eq!((c.family.as_str(), c.because.len()), ("agbcc", 2));
    }

    #[test]
    fn codewarriors_comment_names_its_version_and_release() {
        let mut comment = b"CodeWarrior\x08\x02\x03\x00\x01".to_vec();
        comment.resize(0x2c, 0);
        let elf = elf_with_comment(Architecture::PowerPc, Endianness::Big, &comment);
        let c = identify_bytes(&elf, &[]).compiler.unwrap();
        assert_eq!((c.family.as_str(), c.version.as_deref(), c.product.as_deref()), ("codewarrior", Some("2.3.0.1"), Some("CodeWarrior for GameCube 1.2.5")));
        // A version the catalogue doesn't list is still CodeWarrior, less sure of the release.
        comment[12] = 9;
        let elf = elf_with_comment(Architecture::PowerPc, Endianness::Big, &comment);
        let c = identify_bytes(&elf, &[]).compiler.unwrap();
        assert_eq!((c.family.as_str(), c.product, c.confidence), ("codewarrior", None, "medium"));
    }

    /// A PE with a Rich header like Diablo's: linked by Visual C++ 5.0 SP3 (header 5.10), its code
    /// compiled by 6.0 SP5's Processor Pack, and libraries whose lib.exe was newer.
    #[test]
    fn a_rich_header_names_the_linker_the_header_says_and_the_compiler_of_most_objects() {
        let mut pe = craft_anything_testkit::pe64();
        let opt = 0x80 + 4 + 20;
        (pe[opt + 2], pe[opt + 3]) = (5, 10);
        let mut at = 0x40;
        let mut put = |pe: &mut Vec<u8>, v: u32| {
            pe[at..at + 4].copy_from_slice(&v.to_le_bytes());
            at += 4;
        };
        for v in [0x536e_6144, 0, 0, 0] {
            put(&mut pe, v); // "DanS" and its padding, with a key of 0
        }
        for (id, build, count) in [(19u32, 9049u32, 12u32), (2, 7303, 29), (10, 9044, 72)] {
            put(&mut pe, (id << 16) | build);
            put(&mut pe, count);
        }
        put(&mut pe, u32::from_le_bytes(*b"Rich"));
        put(&mut pe, 0);
        let t = identify_bytes(&pe, &[]);
        let (c, l) = (t.compiler.unwrap(), t.linker.unwrap());
        assert_eq!((c.version.as_deref(), c.product.as_deref()), (Some("12.00.9044"), Some("Visual C++ 6.0 SP5 Processor Pack")));
        assert_eq!((l.version.as_deref(), l.product.as_deref()), (Some("5.10.7303"), Some("Visual C++ 5.0 SP3")));
    }

    /// Go names its own toolchain: the build-info block's version, through `formats::hints`.
    #[test]
    fn a_go_program_is_named_from_its_build_info() {
        let elf = craft_anything_testkit::formats::go_elf();
        let c = identify_bytes(&elf, &[]).compiler.unwrap();
        assert_eq!((c.family.as_str(), c.version.as_deref(), c.confidence), ("go", Some("1.21.5"), "high"));
    }

    #[test]
    fn a_program_with_no_tell_is_unknown_with_the_reason() {
        let elf = elf_with_comment(Architecture::Mips, Endianness::Big, b"");
        let t = identify_bytes(&elf, &[]);
        assert!(t.compiler.is_none() && t.unknown_because.is_some());
    }

    #[test]
    fn a_damaged_file_is_answered_or_refused_never_a_panic() {
        let elf = elf_with_comment(Architecture::X86_64, Endianness::Little, b"\0GCC: (GNU) 13.3.0\0clang version 9\0");
        for cut in (0..elf.len()).step_by(7) {
            let mut bytes = elf.clone();
            bytes.truncate(cut);
            if let Ok(b) = crate::binary::parse_binary(&bytes) {
                let _ = identify(&b, &bytes, &["GNU C".into(), "GCC: (".into()]);
            }
        }
        let mut flipped = elf.clone();
        for i in (0..flipped.len()).step_by(3) {
            flipped[i] ^= 0xa5;
            if let Ok(b) = crate::binary::parse_binary(&flipped) {
                let _ = identify(&b, &flipped, &[]);
            }
        }
    }
}

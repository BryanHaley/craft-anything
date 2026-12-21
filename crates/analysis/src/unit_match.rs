//! How far a rebuild compiles to the original's own code unit by unit, for code that isn't
//! machine code: a .NET method's IL, a Java or Dalvik method's bytecode, a Visual Basic
//! procedure's P-code. As [`crate::insn_match`] does for machine code, each instruction is a token,
//! its opcode and operand: a metadata token or constant-pool index is the name it stands for (two
//! builds number them differently), a branch is the index of the instruction it reaches, and a
//! unit's matched count is the longest common subsequence of the two token lists, its share that
//! over the longer list. The module's share is weighted by the original's instruction count, a
//! unit missing from the rebuild counting 0.

use crate::insn_match::{Difference, common_length};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};

/// Most units read from one module.
pub const MAX_UNITS: usize = 200_000;
/// Most tokens kept per unit.
pub const MAX_TOKENS: usize = 50_000;
/// Tokens shown on each side of a unit's first difference.
const CONTEXT: usize = 6;

/// One unit of code: its name (stable across builds when nothing changed: a method's type, name
/// and signature) and its instructions as tokens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unit {
    pub name: String,
    pub tokens: Vec<String>,
}

/// One of the original's units, scored.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct UnitScore {
    pub name: String,
    pub insns: usize,
    /// The rebuild's unit's instruction count; `None` when the rebuild has no such unit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rebuild_insns: Option<usize>,
    pub matched: usize,
    pub out_of: usize,
    pub percent: f64,
    /// Too different to diff exactly: `matched` is a lower bound.
    pub approximate: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_difference: Option<Difference>,
}

/// The whole module.
#[derive(Debug, Clone, PartialEq, Serialize, Default)]
pub struct UnitsScore {
    /// Every unit of the original's, worst first.
    pub units: Vec<UnitScore>,
    pub matched: u64,
    pub out_of: u64,
    pub percent: f64,
    pub exact: usize,
    /// The rebuild's units the original has none of (they count against nothing, and are listed).
    pub extra: Vec<String>,
}

fn round1(x: f64) -> f64 {
    (x * 10.0).round() / 10.0
}

/// The name a unit is paired on when its full name doesn't pair: the part before its signature
/// (`T::M(int):void` is `T::M`), used only when it is unique on both sides.
fn short_name(name: &str) -> &str {
    name.split_once('(').map_or(name, |(h, _)| h)
}

fn first_difference(a: &[String], b: &[String]) -> Option<Difference> {
    let i = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    (i < a.len().max(b.len())).then(|| Difference {
        index: i,
        original: a.iter().skip(i).take(CONTEXT).cloned().collect(),
        rebuild: b.iter().skip(i).take(CONTEXT).cloned().collect(),
        later: Vec::new(),
        wall: None,
        rebuild_offset: None,
    })
}

/// Score the rebuild's units against the original's, paired by name.
pub fn score_units(original: &[Unit], rebuild: &[Unit]) -> UnitsScore {
    let by_name: HashMap<&str, &Unit> = rebuild.iter().map(|u| (u.name.as_str(), u)).collect();
    let mut short_count: HashMap<&str, (usize, usize)> = HashMap::new();
    for u in original {
        short_count.entry(short_name(&u.name)).or_default().0 += 1;
    }
    for u in rebuild {
        short_count.entry(short_name(&u.name)).or_default().1 += 1;
    }
    let by_short: HashMap<&str, &Unit> =
        rebuild.iter().filter(|u| short_count.get(short_name(&u.name)) == Some(&(1, 1))).map(|u| (short_name(&u.name), u)).collect();
    let mut used = std::collections::HashSet::new();
    let mut out = UnitsScore::default();
    for o in original {
        let r = by_name.get(o.name.as_str()).or_else(|| by_short.get(short_name(&o.name))).copied();
        let s = match r {
            Some(r) => {
                used.insert(r.name.as_str());
                let (matched, exact) = common_length(&o.tokens, &r.tokens);
                let out_of = o.tokens.len().max(r.tokens.len());
                UnitScore {
                    name: o.name.clone(),
                    insns: o.tokens.len(),
                    rebuild_insns: Some(r.tokens.len()),
                    matched,
                    out_of,
                    percent: if out_of == 0 { 100.0 } else { round1(100.0 * matched as f64 / out_of as f64) },
                    approximate: !exact,
                    first_difference: first_difference(&o.tokens, &r.tokens),
                }
            }
            None => UnitScore {
                name: o.name.clone(),
                insns: o.tokens.len(),
                rebuild_insns: None,
                matched: 0,
                out_of: o.tokens.len(),
                percent: 0.0,
                approximate: false,
                first_difference: None,
            },
        };
        // The module's share counts the original's instructions: extra ones in a paired unit
        // lower that unit's share, which scales its count.
        out.out_of += s.insns as u64;
        out.matched += if s.out_of == 0 { s.insns as u64 } else { (s.insns as f64 * s.matched as f64 / s.out_of as f64).floor() as u64 };
        if s.rebuild_insns.is_some() && s.matched == s.out_of {
            out.exact += 1;
        }
        out.units.push(s);
    }
    out.extra = rebuild.iter().filter(|u| !used.contains(u.name.as_str())).map(|u| u.name.clone()).collect();
    out.percent = if out.out_of == 0 { 0.0 } else { round1(100.0 * out.matched as f64 / out.out_of as f64) };
    out.units.sort_by(|a, b| a.percent.total_cmp(&b.percent).then(b.insns.cmp(&a.insns)));
    out
}

/// Turn listing lines `<label>: <opcode> <operand>` into tokens: each line's label dropped, and a
/// label an operand names (a branch target) replaced by the index of the line it labels
/// (`@12`), so one instruction more or less earlier doesn't change every later branch.
pub fn tokens_from_listing(lines: &[String], label_of: impl Fn(&str) -> Option<(String, String)>) -> Vec<String> {
    let split: Vec<(String, String)> = lines.iter().take(MAX_TOKENS).filter_map(|l| label_of(l)).collect();
    let index: BTreeMap<&str, usize> = split.iter().enumerate().map(|(i, (label, _))| (label.as_str(), i)).collect();
    split
        .iter()
        .map(|(_, text)| {
            text.split(' ')
                .map(|w| {
                    let bare = w.trim_end_matches(',');
                    match index.get(bare) {
                        Some(i) => format!("@{i}{}", &w[bare.len()..]),
                        None => w.to_string(),
                    }
                })
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect()
}

/// A .NET assembly's methods with bodies, each as its IL with metadata tokens resolved to the
/// names they stand for (`call System.Console::WriteLine(string):void`) and branches as the
/// index they reach. Units are named by their key (`Type::Name(params):return`).
pub fn il_units(data: &[u8]) -> Result<Vec<Unit>, String> {
    use craft_anything_formats::dotnet::model;
    let a = model::open(data).map_err(|e| format!("not a .NET assembly this reader knows: {e}"))?;
    let opts = model::MemberOptions { include_il: true, max_instructions: MAX_TOKENS, max_types: 100_000, ..Default::default() };
    let m = model::members(&a, &opts);
    let mut out = Vec::new();
    for t in &m.types {
        for meth in &t.methods {
            let Some(il) = meth.body.as_ref().and_then(|b| b.il.as_ref()) else { continue };
            if out.len() >= MAX_UNITS {
                return Ok(out);
            }
            let tokens = tokens_from_listing(il, |l| l.split_once(": ").map(|(a, b)| (a.to_string(), stable_il_names(b))));
            out.push(Unit { name: meth.key.clone(), tokens });
        }
    }
    Ok(out)
}

/// An IL operand with the names a compiler makes up afresh on every build made stable: the .NET
/// Framework compilers name their array-data class `<PrivateImplementationDetails>{GUID}`, a new
/// GUID each time, so two builds of the same source would never match on it.
fn stable_il_names(text: &str) -> String {
    const PID: &str = "<PrivateImplementationDetails>{";
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find(PID) {
        let after = &rest[i + PID.len()..];
        match after.find('}') {
            Some(j) if j == 36 && after[..j].bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') => {
                out.push_str(&rest[..i]);
                out.push_str("<PrivateImplementationDetails>");
                rest = &after[j + 1..];
            }
            _ => {
                out.push_str(&rest[..i + PID.len()]);
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Most bytes read from one class in a jar.
const MAX_CLASS_BYTES: u64 = 64 << 20;
/// Most entries read from a jar's directory.
const MAX_JAR_ENTRIES: usize = 200_000;

/// A class file's methods (or every class's in a jar), each as its bytecode with constant-pool
/// references resolved to what they name and branches as the index they reach. Units are named
/// `pkg.Class::name(descriptor)`.
pub fn jvm_units(data: &[u8]) -> Result<Vec<Unit>, String> {
    use craft_anything_formats::{java_class, zip};
    let mut out = Vec::new();
    if java_class::is_class(data) {
        class_units(&java_class::parse(data).map_err(|e| format!("not a class file this reader knows: {e}"))?, &mut out);
        return Ok(out);
    }
    let z = zip::parse(data, MAX_JAR_ENTRIES).map_err(|e| format!("neither a class file nor a jar this reader knows: {e:?}"))?;
    for e in z.entries.iter().filter(|e| !e.is_dir && e.name.ends_with(".class")) {
        if out.len() >= MAX_UNITS {
            break;
        }
        let Ok(bytes) = zip::read_entry(data, e, MAX_CLASS_BYTES) else { continue };
        if let Ok(cf) = java_class::parse(&bytes) {
            class_units(&cf, &mut out);
        }
    }
    Ok(out)
}

/// The javac options a class file or jar's own debug attributes and versions record: `-g` when its
/// methods name their local variables (an attribute's name is in the class's constant pool, so a
/// `LocalVariableTable` there was written), `-g:none` when nothing names a line or source file
/// (javac's default writes both), and `--release N` from the newest class version (Java 8
/// onward). Empty when it holds no code.
pub fn javac_options(data: &[u8]) -> Vec<String> {
    use craft_anything_formats::{java_class, zip};
    let mut classes: Vec<(java_class::ClassFile, bool)> = Vec::new();
    let mut add = |bytes: &[u8]| {
        if let Ok(cf) = java_class::parse(bytes) {
            classes.push((cf, names_local_variables(bytes)));
        }
    };
    if java_class::is_class(data) {
        add(data);
    } else if let Ok(z) = zip::parse(data, MAX_JAR_ENTRIES) {
        for e in z.entries.iter().filter(|e| !e.is_dir && e.name.ends_with(".class")).take(MAX_UNITS) {
            if let Ok(bytes) = zip::read_entry(data, e, MAX_CLASS_BYTES) {
                add(&bytes);
            }
        }
    }
    let with_code: Vec<&(java_class::ClassFile, bool)> = classes.iter().filter(|(c, _)| c.methods.iter().any(|m| m.code.is_some())).collect();
    if with_code.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    if let Some(major) = with_code.iter().map(|(c, _)| c.version.major).max().filter(|m| *m >= 52) {
        out.push("--release".to_string());
        out.push((major - 44).to_string());
    }
    let lines = with_code.iter().any(|(c, _)| c.methods.iter().filter_map(|m| m.code.as_ref()).any(|k| !k.line_numbers.is_empty()));
    if with_code.iter().any(|(_, lvt)| *lvt) {
        out.push("-g".to_string());
    } else if !lines && with_code.iter().all(|(c, _)| c.source_file.is_none()) {
        out.push("-g:none".to_string());
    }
    out
}

/// Whether a class's constant pool holds the name `LocalVariableTable` (a Utf8 entry: tag 1, then
/// its length, 18): only a class that has the attribute names it.
fn names_local_variables(class: &[u8]) -> bool {
    class.windows(21).any(|w| w[..3] == [1, 0, 18] && &w[3..] == b"LocalVariableTable")
}

fn class_units(cf: &craft_anything_formats::java_class::ClassFile, out: &mut Vec<Unit>) {
    use craft_anything_formats::java_ops;
    let class = craft_anything_formats::java_class::internal_to_dotted(&cf.this_class);
    for m in &cf.methods {
        let Some(code) = &m.code else { continue };
        if out.len() >= MAX_UNITS {
            return;
        }
        let (insns, _) = java_ops::decode(&code.bytecode, MAX_TOKENS);
        let index: BTreeMap<i64, usize> = insns.iter().enumerate().map(|(i, x)| (i64::from(x.pc), i)).collect();
        let at = |pc: i64| index.get(&pc).map_or_else(|| "@?".to_string(), |i| format!("@{i}"));
        let tokens = insns
            .iter()
            .map(|i| {
                if let Some(sw) = &i.switch {
                    let cases: Vec<String> = sw.pairs.iter().map(|(k, t)| format!("{k}:{}", at(*t))).collect();
                    format!("{} default:{} {}", i.name, at(sw.default), cases.join(" "))
                } else if let Some(b) = i.branch {
                    format!("{} {}", i.name, at(b))
                } else {
                    cf.format_insn(i)
                }
            })
            .collect();
        out.push(Unit { name: format!("{class}::{}{}", m.name, m.descriptor), tokens });
    }
}

/// A dex file's methods, each as its Dalvik bytecode with indexes resolved to what they name and
/// branches (and switch targets) as the index they reach. Units are named `Lpkg/Class;->name(…)R`.
pub fn dex_units(data: &[u8]) -> Result<Vec<Unit>, String> {
    use craft_anything_formats::{dex, dex_ops};
    let d = dex::parse(data).map_err(|e| format!("not a dex file this reader knows: {e}"))?;
    let mut out = Vec::new();
    for c in &d.classes {
        let cd = d.class_data(c);
        for m in cd.direct_methods.iter().chain(&cd.virtual_methods) {
            if out.len() >= MAX_UNITS {
                return Ok(out);
            }
            let Some(code) = d.code(m.code_off).filter(|_| m.code_off != 0) else { continue };
            let (insns, _) = dex_ops::decode(&code.insns, MAX_TOKENS);
            let lines: Vec<String> = insns.iter().map(|i| format!(":{:04x}\t{}", i.offset, d.format_insn(i))).collect();
            let tokens = tokens_from_listing(&lines, |l| l.split_once('\t').map(|(a, b)| (a.to_string(), b.to_string())));
            out.push(Unit { name: d.method_ref(m.method_idx), tokens });
        }
    }
    Ok(out)
}

/// A Visual Basic P-code program's procedures, each as its P-code byte by byte (no table of
/// P-code's opcodes is built in yet, so an instruction isn't told from its operands). Units are
/// named `Object#n`, the object's nth procedure in source order: a compiled P-code program keeps
/// no procedure names.
pub fn pcode_units(data: &[u8]) -> Result<Vec<Unit>, String> {
    let procs = craft_anything_formats::vb6::pcode_procedures(data)?;
    Ok(procs
        .into_iter()
        .take(MAX_UNITS)
        .map(|p| Unit { name: format!("{}#{}", p.object, p.index), tokens: p.pcode.iter().take(MAX_TOKENS).map(|b| format!("{b:02x}")).collect() })
        .collect())
}

/// What varies between two builds of the same source (a name made from a random GUID, a time
/// stamp): for each token that differs, the text before and after the part that differs. A token
/// with that text around anything is the same token whatever is between; [`Noise::apply`] blanks
/// what's between, on both sides, before scoring. A difference with nothing shared around it
/// isn't kept: it would make every token the same.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Noise {
    pub patterns: Vec<(String, String)>,
    /// Units the two builds have different instruction counts in, so not compared.
    pub unequal_units: Vec<String>,
}

/// Most patterns kept.
const MAX_PATTERNS: usize = 1_000;

impl Noise {
    /// Compare two builds of the same source, unit by unit.
    pub fn between(a: &[Unit], b: &[Unit]) -> Noise {
        let by_name: HashMap<&str, &Unit> = b.iter().map(|u| (u.name.as_str(), u)).collect();
        let mut patterns = std::collections::BTreeSet::new();
        let mut unequal = Vec::new();
        for u in a {
            let Some(v) = by_name.get(u.name.as_str()) else { continue };
            if u.tokens.len() != v.tokens.len() {
                unequal.push(u.name.clone());
                continue;
            }
            for (x, y) in u.tokens.iter().zip(&v.tokens).filter(|(x, y)| x != y) {
                let pre = x.char_indices().zip(y.chars()).take_while(|((_, c), d)| c == d).last().map_or(0, |((i, c), _)| i + c.len_utf8());
                let (xr, yr) = (&x[pre..], &y[pre..]);
                let suf = xr.chars().rev().zip(yr.chars().rev()).take_while(|(c, d)| c == d).map(|(c, _)| c.len_utf8()).sum::<usize>();
                if pre + suf > 0 && patterns.len() < MAX_PATTERNS {
                    patterns.insert((x[..pre].to_string(), x[x.len() - suf..].to_string()));
                }
            }
        }
        Noise { patterns: patterns.into_iter().collect(), unequal_units: unequal }
    }

    /// Blank what varies in every token a pattern fits.
    pub fn apply(&self, units: &mut [Unit]) {
        if self.patterns.is_empty() {
            return;
        }
        for u in units {
            for t in &mut u.tokens {
                if let Some((p, s)) = self.patterns.iter().find(|(p, s)| t.len() >= p.len() + s.len() && t.starts_with(p.as_str()) && t.ends_with(s.as_str())) {
                    *t = format!("{p}*{s}");
                }
            }
        }
    }
}

/// A module's units for the code it carries, or why they can't be read.
pub fn units_of(code: craft_anything_formats::toolchain::entry::Code, data: &[u8]) -> Result<Vec<Unit>, String> {
    use craft_anything_formats::toolchain::entry::Code;
    match code {
        Code::Cil => il_units(data),
        Code::Jvm => jvm_units(data),
        Code::Dex => dex_units(data),
        Code::VbPcode => pcode_units(data),
        other => Err(format!("{} isn't scored unit by unit yet", other.name())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unit(name: &str, toks: &[&str]) -> Unit {
        Unit { name: name.into(), tokens: toks.iter().map(|s| s.to_string()).collect() }
    }

    #[test]
    fn units_pair_by_name_and_a_missing_one_counts_nothing() {
        let o = [unit("A::f(int):int", &["ldarg.0", "ldc.i4.1", "add", "ret"]), unit("A::g():void", &["ret"])];
        let r = [unit("A::f(int):int", &["ldarg.0", "ldc.i4.2", "add", "ret"]), unit("A::h():void", &["ret"])];
        let s = score_units(&o, &r);
        assert_eq!((s.matched, s.out_of), (3, 5));
        assert_eq!(s.extra, ["A::h():void"]);
        let g = s.units.iter().find(|u| u.name == "A::g():void").unwrap();
        assert!(g.rebuild_insns.is_none() && g.percent == 0.0);
        let f = s.units.iter().find(|u| u.name == "A::f(int):int").unwrap();
        assert_eq!(f.first_difference.as_ref().map(|d| d.index), Some(1));
        assert!(s.units[0].percent <= s.units[1].percent, "worst first");
    }

    #[test]
    fn extra_instructions_in_the_rebuild_lower_its_share() {
        let o = [unit("A::f():void", &["nop", "ret"])];
        let r = [unit("A::f():void", &["nop", "nop", "nop", "ret"])];
        let s = score_units(&o, &r);
        assert!(s.percent < 100.0 && s.matched < s.out_of);
    }

    #[test]
    fn a_unit_whose_signature_was_written_differently_pairs_by_name_when_that_is_unique() {
        let o = [unit("A::f(int):int", &["ret"])];
        let r = [unit("A::f(Int32):Int32", &["ret"])];
        assert_eq!(score_units(&o, &r).percent, 100.0);
        // Two overloads on one side aren't guessed between.
        let r = [unit("A::f(Int32):Int32", &["ret"]), unit("A::f(Int64):Int32", &["ret"])];
        assert_eq!(score_units(&o, &r).percent, 0.0);
    }

    #[test]
    fn a_branch_names_the_index_it_reaches_not_its_offset() {
        let a = tokens_from_listing(&["IL_0000: ldarg.0".into(), "IL_0001: brtrue.s IL_0004".into(), "IL_0003: ret".into(), "IL_0004: nop".into()], |l| {
            l.split_once(": ").map(|(a, b)| (a.into(), b.into()))
        });
        let b = tokens_from_listing(&["IL_0000: ldarg.0".into(), "IL_0001: brtrue IL_0007".into(), "IL_0006: ret".into(), "IL_0007: nop".into()], |l| {
            l.split_once(": ").map(|(a, b)| (a.into(), b.into()))
        });
        assert_eq!(a[1], "brtrue.s @3");
        assert_eq!(b[1], "brtrue @3");
        let sw = tokens_from_listing(&["L0: switch L0, L1".into(), "L1: ret".into()], |l| l.split_once(": ").map(|(a, b)| (a.into(), b.into())));
        assert_eq!(sw[0], "switch @0, @1");
    }

    /// The javac options a class records: its version gives `--release`, and with lines and a
    /// source file but no local variables' names it was built with javac's default `-g` level.
    #[test]
    fn a_classs_debug_attributes_and_version_say_how_javac_was_run() {
        let class = craft_anything_testkit::java::hello_class();
        let o = javac_options(&class);
        assert_eq!(o[..2], ["--release", "8"], "{o:?}");
        assert!(!o.iter().any(|f| f.starts_with("-g")), "{o:?}");
        let mut named = class.clone();
        named.extend_from_slice(&[1, 0, 18]);
        named.extend_from_slice(b"LocalVariableTable");
        assert!(names_local_variables(&named) && !names_local_variables(&class));
        assert!(javac_options(b"not a class").is_empty());
        for cut in (0..class.len()).step_by(7) {
            let _ = javac_options(&class[..cut]);
        }
    }

    #[test]
    fn a_class_files_methods_are_units_with_names_resolved() {
        let class = craft_anything_testkit::java::hello_class();
        let units = jvm_units(&class).expect("a class file");
        assert!(!units.is_empty());
        let main = units.iter().find(|u| u.name.contains("::run(")).expect("run");
        assert!(main.tokens.iter().any(|t| t.contains("println") || t.contains("System")), "{:?}", main.tokens);
        // The same class against itself matches entirely.
        assert_eq!(score_units(&units, &units).percent, 100.0);
        for cut in (0..class.len()).step_by(5) {
            let _ = jvm_units(&class[..cut]);
        }
        let _ = dex_units(b"dex\n035\0garbage");
    }

    #[test]
    fn a_made_up_guid_in_a_compiler_generated_name_doesnt_count() {
        let a = stable_il_names("ldtoken <PrivateImplementationDetails>{BB19BDC9-37BC-4016-8433-AE3E1EFBF03B}::$$method0x6000002-1");
        let b = stable_il_names("ldtoken <PrivateImplementationDetails>{6399E4A1-2F60-46F1-8EB2-0697DDEEF857}::$$method0x6000002-1");
        assert_eq!(a, b);
        // A field of another name still differs, and anything else is left as it is.
        assert_ne!(a, stable_il_names("ldtoken <PrivateImplementationDetails>{6399E4A1-2F60-46F1-8EB2-0697DDEEF857}::$$method0x6000003-1"));
        assert_eq!(stable_il_names("ldstr \"<PrivateImplementationDetails>{x}\""), "ldstr \"<PrivateImplementationDetails>{x}\"");
    }

    #[test]
    fn a_file_that_isnt_an_assembly_is_an_error_not_a_panic() {
        assert!(il_units(b"MZ not really").is_err());
        assert!(il_units(&[]).is_err());
    }

    #[test]
    fn what_two_builds_of_the_same_source_disagree_on_doesnt_count() {
        let unit =
            |stamp: &str, n: &str| Unit { name: "T::M()".into(), tokens: vec!["ldc 1".into(), format!("ldstr \"built {stamp} ok\""), format!("call {n}")] };
        // Two rebuilds of one source: the stamp differs; the original was built at another time.
        let (a, b) = (vec![unit("0912", "F")], vec![unit("1155", "F")]);
        let noise = Noise::between(&a, &b);
        assert_eq!(noise.patterns.len(), 1, "{noise:?}");
        let (mut original, mut rebuild) = (vec![unit("2003", "F")], a.clone());
        assert!(score_units(&original, &rebuild).percent < 100.0);
        noise.apply(&mut original);
        noise.apply(&mut rebuild);
        assert_eq!(score_units(&original, &rebuild).percent, 100.0);
        // A real difference still counts: the call names another function.
        let mut other = vec![unit("2003", "G")];
        noise.apply(&mut other);
        assert!(score_units(&other, &rebuild).percent < 100.0);
        // Tokens that share nothing make no pattern, and units of different lengths aren't compared.
        let bare = |t: &str| vec![Unit { name: "T::M()".into(), tokens: vec![t.into()] }];
        assert!(Noise::between(&bare("x"), &bare("y")).patterns.is_empty());
        let longer = vec![Unit { name: "T::M()".into(), tokens: vec!["a".into(), "b".into()] }];
        assert_eq!(Noise::between(&bare("a"), &longer).unequal_units, vec!["T::M()".to_string()]);
    }
}

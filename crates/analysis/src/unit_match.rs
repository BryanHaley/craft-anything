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
}

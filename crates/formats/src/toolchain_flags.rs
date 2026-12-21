//! Which flags compiled a program, from what they leave behind: switches a compiler recorded in
//! its debug information, the file's headers (position independence, the ABI, the processor
//! level, the linker's options), the exception tables and symbols a model brings, and the shape
//! of the code ([`CodeShape`], measured a layer up where instructions are decoded). Every finding
//! lists its evidence and says how sure it is; what nothing shows is unknown, with the reason.

use super::{OptLevels, catalogue};
use crate::binary::{Arch, Binary, Format, SymbolKind};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Fewest functions a shape is judged on.
const MIN_FUNCTIONS: usize = 10;
/// Most candidate flag sets [`candidates`] gives.
pub const MAX_CANDIDATES: usize = 16;

/// Which reading of the tells a saved suggestion came from, raised whenever what [`judge`]
/// suggests for the same program changes (2: Visual C++ .NET's /GS asked for by name; 3: /GX
/// told from C++ exception frames), so a suggestion saved by an older reading is read again.
pub const READING: u32 = 3;

/// What the code looks like, measured by `craft_anything_analysis::flag_shape`. Counts are of
/// functions unless they say otherwise.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CodeShape {
    /// The decoder's processor name (`x86`, `x86_64`, `arm64`, `thumb`, `mips`, …).
    pub processor: String,
    /// Functions looked at.
    pub functions: usize,
    /// Functions left out because debug information places them outside the program's own objects.
    #[serde(default)]
    pub library_functions: usize,
    /// Set up a frame pointer from the stack pointer near their entry.
    pub frame_pointer: usize,
    /// Whether arguments arrive in registers (not on 32-bit x86).
    pub register_arguments: bool,
    /// Store an argument register to a stack slot in their first instructions.
    pub argument_spills: usize,
    /// Look unoptimised: an argument spilled on entry, or a value stored to a stack slot and read
    /// straight back (an optimiser keeps it in the register).
    pub unoptimised_looking: usize,
    /// Instructions looked at, and how many read or write a stack slot.
    pub instructions: usize,
    pub stack_accesses: usize,
    /// A stack slot stored and read back by the next instruction (instructions).
    pub store_reloads: usize,
    /// End in a jump to another function.
    pub tail_calls: usize,
    /// Loops, and loops whose body repeats one step several times.
    pub loops: usize,
    pub unrolled_loops: usize,
    /// Function starts looked at, and how many are 16-byte aligned.
    pub starts: usize,
    pub aligned_16: usize,
    /// Gaps between functions by their filling: `int3`, `nop`, `multi-byte nop`, `zero`, `other`.
    pub padding: BTreeMap<String, usize>,
    /// Return, and of those how many pop their own arguments (`ret n`).
    pub returning: usize,
    pub callee_pops: usize,
    /// Read the /GS security cookie (when the program names one).
    pub cookie_checks: usize,
    /// Call `__stack_chk_fail`.
    pub stack_checks: usize,
    /// Start with `endbr32`/`endbr64`.
    pub endbr: usize,
    /// Instructions the catalogue's `isa_insn` lists, by mnemonic.
    pub isa_instructions: BTreeMap<String, usize>,
}

/// One flag, or one aspect of how the program was compiled.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    /// recorded_switches, optimisation, frame_pointer, stack_protector, control_flow_protection,
    /// alignment, calling_convention, position_independence, exceptions, instruction_set,
    /// isa_level, linker
    pub aspect: String,
    /// In words.
    pub answer: String,
    /// The switch it means for this compiler, when there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flag: Option<String>,
    /// high (written in the file), medium (the code's shape, clearly), low (a lean), unknown.
    pub confidence: String,
    /// What was measured or found.
    pub evidence: Vec<String>,
}

/// The flags a program's tells point to.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Flags {
    pub findings: Vec<Finding>,
    /// The switches the findings suggest, for a first build to try.
    pub suggested: Vec<String>,
    /// The code shape judged, when the code was decoded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shape: Option<CodeShape>,
}

impl Flags {
    pub fn finding(&self, aspect: &str) -> Option<&Finding> {
        self.findings.iter().find(|f| f.aspect == aspect)
    }
}

fn finding(aspect: &str, answer: impl Into<String>, flag: Option<String>, confidence: &str, evidence: Vec<String>) -> Finding {
    Finding { aspect: aspect.into(), answer: answer.into(), flag, confidence: confidence.into(), evidence }
}

fn pct(n: usize, of: usize) -> String {
    if of == 0 { "0%".into() } else { format!("{:.0}%", n as f64 * 100.0 / of as f64) }
}

fn ratio(n: usize, of: usize) -> f64 {
    if of == 0 { 0.0 } else { n as f64 / of as f64 }
}

/// Whether the program was optimised as a whole at link time: Microsoft's link-time code
/// generation counted in the Rich header, or the local symbols GCC's and Clang's LTO rename
/// (`f.lto_priv.0`, `f.llvm.123`).
fn whole_program(cat: &crate::toolchain::Catalogue, b: &Binary, data: &[u8]) -> Option<Finding> {
    if b.format == Format::Pe
        && let Ok(h) = crate::pe::headers(data)
    {
        let rich = crate::pe::rich_header(data, h.pe_offset).unwrap_or_default();
        let count =
            |kind: &str| -> u32 { rich.iter().filter(|(id, _, _)| cat.rich_product.iter().any(|p| p.kind == kind && p.ids.contains(id))).map(|e| e.2).sum() };
        let (ltcg, pogo) = (count("ltcg"), count("pogo"));
        if pogo > 0 {
            return Some(finding(
                "whole_program",
                "link-time code generation with profile-guided optimisation",
                Some("/GL (link /LTCG:PGOPTIMIZE)".into()),
                "high",
                vec![format!("the Rich header counts {pogo} objects compiled for profile-guided optimisation")],
            ));
        }
        if ltcg > 0 {
            return Some(finding(
                "whole_program",
                "link-time code generation",
                Some("/GL (link /LTCG)".into()),
                "high",
                vec![format!("the Rich header counts {ltcg} objects compiled for link-time code generation")],
            ));
        }
        return None;
    }
    let lto = b.symbols.iter().filter(|s| s.name.contains(".lto_priv.")).count();
    if lto > 0 {
        return Some(finding(
            "whole_program",
            "link-time optimisation (GCC)",
            Some("-flto".into()),
            "high",
            vec![format!("{lto} symbols carry GCC's .lto_priv suffix")],
        ));
    }
    let thin = b.symbols.iter().filter(|s| s.name.rsplit_once(".llvm.").is_some_and(|(_, n)| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))).count();
    if thin > 0 {
        return Some(finding(
            "whole_program",
            "ThinLTO (Clang)",
            Some("-flto=thin".into()),
            "high",
            vec![format!("{thin} symbols carry ThinLTO's .llvm. suffix")],
        ));
    }
    None
}

/// The ELF header's `e_flags`.
pub fn elf_flags(b: &Binary, data: &[u8]) -> Option<u32> {
    if b.format != Format::Elf || !data.starts_with(b"\x7fELF") {
        return None;
    }
    let at = if *data.get(4)? == 1 { 0x24 } else { 0x30 };
    let raw: [u8; 4] = data.get(at..at + 4)?.try_into().ok()?;
    Some(if *data.get(5)? == 1 { u32::from_le_bytes(raw) } else { u32::from_be_bytes(raw) })
}

/// Of the switches a producer recorded, those that shape the code: debug-information, include,
/// macro, warning, path-mapping and dependency switches are left out.
pub fn codegen_switches(switches: &[String]) -> Vec<String> {
    const PREFIX: &[&str] = &[
        "-g",
        "-I",
        "-D",
        "-U",
        "-W",
        "-M",
        "-fdebug-prefix-map",
        "-ffile-prefix-map",
        "-fmacro-prefix-map",
        "-fdiagnostics",
        "-iquote",
        "-isystem",
        "-include",
        "-dumpbase",
        "-auxbase",
    ];
    const EXACT: &[&str] = &["-c", "-o", "-pipe", "-quiet"];
    switches.iter().filter(|s| !EXACT.contains(&s.as_str()) && !PREFIX.iter().any(|d| s.starts_with(d))).cloned().collect()
}

/// The switches a compile unit's producer recorded (GCC writes its command line's switches after
/// its version: `GNU C17 13.3.0 -mtune=generic -O2 -g`).
pub fn recorded_switches(producer: &str) -> Vec<String> {
    producer.split_whitespace().skip_while(|w| !w.starts_with('-')).filter(|w| w.starts_with('-')).take(64).map(str::to_string).collect()
}

/// The family's levels from the catalogue.
pub fn levels(family: &str) -> Option<&'static OptLevels> {
    catalogue().ok()?.optimisation.iter().find(|o| o.families.iter().any(|f| f == family))
}

fn level_flag(l: &OptLevels, level: &str) -> Option<String> {
    match level {
        "none" => Some(l.none.clone()),
        "light" => l.light.clone(),
        "speed" => Some(l.speed.clone()),
        "size" => l.size.clone(),
        _ => None,
    }
}

/// A switch a recorded command line holds, the last that starts with one of `prefixes`.
fn switch<'a>(recorded: &'a [String], prefixes: &[&str]) -> Option<&'a String> {
    recorded.iter().rev().find(|s| prefixes.iter().any(|p| s.starts_with(p)))
}

/// Judge the flags. `family` is the compiler [`super::identify`] named; `shape` is the code's,
/// when it could be decoded.
pub fn judge(b: &Binary, data: &[u8], producers: &[String], family: Option<&str>, shape: Option<&CodeShape>) -> Result<Flags, String> {
    let cat = catalogue()?;
    let mut out = Flags { shape: shape.cloned(), ..Flags::default() };
    let fam = family.unwrap_or("");
    let lv = levels(fam);
    let x86_32 = matches!(b.arch, Arch::X86) || shape.is_some_and(|s| s.processor == "x86");
    let x86 = x86_32 || matches!(b.arch, Arch::X86_64);

    // Switches a compiler recorded: the most common set among the compile units.
    let mut sets: BTreeMap<Vec<String>, usize> = BTreeMap::new();
    for p in producers.iter().take(4096) {
        let s = recorded_switches(p);
        if !s.is_empty() {
            *sets.entry(s).or_default() += 1;
        }
    }
    let recorded: Vec<String> = sets.iter().max_by_key(|(_, n)| **n).map(|(s, _)| s.clone()).unwrap_or_default();
    if !recorded.is_empty() {
        let n = sets.get(&recorded).copied().unwrap_or(0);
        out.findings.push(finding(
            "recorded_switches",
            recorded.join(" "),
            None,
            "high",
            vec![format!("the debug information's producer of {n} of {} compile units records these switches", producers.len())],
        ));
    }

    // Optimisation.
    let (opt, opt_level) = optimisation(fam, lv, b, shape, &recorded);
    out.findings.push(opt);

    // Frame pointer.
    out.findings.push(frame_pointer(fam, b, shape, &recorded, opt_level.as_deref()));

    // Stack protector.
    out.findings.push(stack_protector(fam, b, data, shape, &recorded));

    // Control-flow protection.
    if let Some(f) = control_flow(b, shape, &recorded, x86) {
        out.findings.push(f);
    }

    // Alignment and padding.
    if let Some(s) = shape.filter(|s| s.starts >= MIN_FUNCTIONS) {
        let total: usize = s.padding.values().sum();
        let top = s.padding.iter().max_by_key(|(_, n)| **n);
        let mut ev = vec![format!("{} of {} function starts ({}) are 16-byte aligned", s.aligned_16, s.starts, pct(s.aligned_16, s.starts))];
        let answer = match top {
            Some((kind, n)) if total > 0 => {
                ev.push(format!("{n} of {total} gaps between functions are filled with {kind}"));
                format!("gaps between functions filled with {kind}; {} of starts 16-byte aligned", pct(s.aligned_16, s.starts))
            }
            _ => format!("no gaps between functions; {} of starts 16-byte aligned", pct(s.aligned_16, s.starts)),
        };
        let flag = (lv.is_some_and(|l| l.aligned_at_speed.iter().any(|a| a == b.arch.name())) && ratio(s.aligned_16, s.starts) >= 0.5)
            .then(|| "-falign-functions=16 (on at -O2)".to_string());
        out.findings.push(finding("alignment", answer, flag, "medium", ev));
    }

    // Calling convention.
    out.findings.push(calling_convention(fam, b, data, shape, x86_32));

    // Position independence.
    out.findings.push(position_independence(b, data, &recorded));

    // Exceptions.
    out.findings.push(exceptions(cat, fam, b, data));

    // Thumb or ARM.
    if matches!(b.arch, Arch::Arm) {
        out.findings.push(instruction_set(fam, b, shape, &recorded));
    }

    // MIPS level.
    if matches!(b.arch, Arch::Mips | Arch::MipsEl | Arch::Mips64 | Arch::Mips64El) {
        let mut level = isa_level(cat, b, data, shape, &recorded);
        // IDO compiles 32-bit code at MIPS I or II only: -mips3 means 64-bit to it.
        if fam == "ido" && matches!(b.arch, Arch::Mips | Arch::MipsEl) && level.flag.as_deref().is_some_and(|f| !matches!(f, "-mips1" | "-mips2")) {
            level.evidence.push(format!(
                "IDO builds 32-bit code at MIPS I or II only ({} means 64-bit to it), so this level came from code built another way (assembly, another compiler): no switch is suggested",
                level.flag.as_deref().unwrap_or_default()
            ));
            level.flag = None;
        }
        out.findings.push(level);
    }

    // Whole-program optimisation: a function's code then depends on its callers, so it is
    // matched with the units around it.
    if let Some(f) = whole_program(cat, b, data) {
        out.findings.push(f);
    }

    // The linker's options a PE header keeps.
    if b.format == Format::Pe
        && let Ok(h) = crate::pe::headers(data)
    {
        let dc = h.dll_characteristics;
        let mut opts = Vec::new();
        for (bit, name) in
            [(0x40u16, "/DYNAMICBASE"), (0x100, "/NXCOMPAT"), (0x20, "/HIGHENTROPYVA"), (0x4000, "/GUARD:CF"), (0x400, "(no SEH: /SAFESEH:NO or none needed)")]
        {
            if dc & bit != 0 {
                opts.push(name);
            }
        }
        let mut ev = vec![format!("DllCharacteristics {dc:#06x}")];
        if let Some(p) = b.info.get("pdb_path") {
            opts.push("/DEBUG");
            ev.push(format!("the debug directory names {p}"));
        }
        let answer = if opts.is_empty() { "no optional linker features set".to_string() } else { opts.join(" ") };
        out.findings.push(finding("linker", answer, None, "high", ev));
    }

    out.suggested = suggested(&out, lv, &recorded);
    Ok(out)
}

/// The optimisation finding and the level it names (`none`, `light`, `speed`, `size`).
fn optimisation(fam: &str, lv: Option<&OptLevels>, b: &Binary, shape: Option<&CodeShape>, recorded: &[String]) -> (Finding, Option<String>) {
    let (shaped, shaped_level) = shape_optimisation(lv, b, shape);
    if let Some(o) = switch(recorded, &["-O"]) {
        let level = match o.as_str() {
            "-O0" => "none",
            "-O1" | "-O" => "light",
            "-Os" | "-Oz" => "size",
            _ => "speed",
        };
        let mut ev = vec![format!("recorded switch {o}")];
        ev.push(format!("the code's shape alone says: {} ({})", shaped.answer, shaped.confidence));
        ev.extend(shaped.evidence);
        return (finding("optimisation", format!("{o} (recorded)"), Some(o.clone()), "high", ev), Some(level.into()));
    }
    if fam.is_empty() && shaped_level.is_some() {
        let mut f = shaped;
        f.evidence.push("the compiler is unknown, so the level is named by its shape, not a switch".into());
        return (f, shaped_level);
    }
    (shaped, shaped_level)
}

fn shape_optimisation(lv: Option<&OptLevels>, b: &Binary, shape: Option<&CodeShape>) -> (Finding, Option<String>) {
    let Some(s) = shape else {
        return (finding("optimisation", "unknown", None, "unknown", vec!["the code couldn't be decoded, and no switch is recorded".into()]), None);
    };
    if s.functions < MIN_FUNCTIONS {
        return (finding("optimisation", "unknown", None, "unknown", vec![format!("only {} functions could be looked at", s.functions)]), None);
    }
    let unopt = ratio(s.unoptimised_looking, s.functions);
    let mut ev = vec![
        format!(
            "{} of {} functions ({}) look unoptimised (an argument stored to the stack on entry, or a value stored to a stack slot and read straight back)",
            s.unoptimised_looking,
            s.functions,
            pct(s.unoptimised_looking, s.functions)
        ),
        format!(
            "{} of {} instructions ({}) read or write a stack slot; {} store a slot the next one reads back",
            s.stack_accesses,
            s.instructions,
            pct(s.stack_accesses, s.instructions),
            s.store_reloads
        ),
        format!("{} functions end in a tail call; {} of {} loops repeat their body (unrolled)", s.tail_calls, s.unrolled_loops, s.loops),
    ];
    if s.register_arguments {
        ev.push(format!("{} functions store an argument register to the stack on entry", s.argument_spills));
    }
    if s.library_functions > 0 {
        ev.push(format!("{} functions the debug information doesn't place in the program's own objects (a runtime library's, or named only by a public symbol) are left out", s.library_functions));
    }
    let name = |level: &str| lv.and_then(|l| level_flag(l, level));
    let answer_of = |level: &str, words: &str| -> String { name(level).map_or_else(|| words.to_string(), |f| format!("{f} ({words})")) };
    if unopt >= 0.6 {
        return (finding("optimisation", answer_of("none", "unoptimised"), name("none"), "medium", ev), Some("none".into()));
    }
    if unopt > 0.25 {
        ev.push(
            "between the two: some code unoptimised and some optimised, as when a program's own code is built one way and its runtime library another".into(),
        );
        return (finding("optimisation", "mixed", None, "unknown", ev), None);
    }
    // Optimised: which level.
    let Some(l) = lv else {
        ev.push("the compiler is unknown, so its levels can't be told apart".into());
        return (finding("optimisation", "optimised", None, "medium", ev), Some("optimised".into()));
    };
    let tails = s.tail_calls > 0 && ratio(s.tail_calls, s.functions) >= 0.01;
    let at = |list: &[String], level: &str| list.iter().any(|x| x == level);
    if l.aligned_at_speed.iter().any(|a| a == b.arch.name()) && s.starts >= MIN_FUNCTIONS {
        let al = ratio(s.aligned_16, s.starts);
        ev.push(format!("this compiler aligns function starts to 16 bytes only at {} here", l.speed));
        if al >= 0.5 {
            return (finding("optimisation", answer_of("speed", "optimised for speed"), name("speed"), "medium", ev), Some("speed".into()));
        }
        if al <= 0.3 {
            if tails && at(&l.tail_calls_at, "size") {
                return (finding("optimisation", answer_of("size", "optimised for size"), name("size"), "medium", ev), Some("size".into()));
            }
            if !tails && l.light.is_some() && !at(&l.tail_calls_at, "light") {
                ev.push("no tail calls, which it makes at every optimising level but the lightest".into());
                return (finding("optimisation", answer_of("light", "lightly optimised"), name("light"), "low", ev), Some("light".into()));
            }
        }
    }
    if !tails && l.light.is_some() && !at(&l.tail_calls_at, "light") && at(&l.tail_calls_at, "speed") {
        ev.push("no tail calls, which it makes at every optimising level but the lightest".into());
        return (finding("optimisation", answer_of("light", "lightly optimised"), name("light"), "low", ev), Some("light".into()));
    }
    let choices: Vec<String> = ["light", "speed", "size"].iter().filter_map(|x| level_flag(l, x)).collect();
    ev.push(format!("nothing measured separates {}", choices.join(", ")));
    (finding("optimisation", "optimised", None, "medium", ev), Some("optimised".into()))
}

/// A level's instructions must number at least this many, and at least one in
/// [`STRAY_PER`] of those decoded, to count: fewer could be data decoded as code.
const MIN_ISA_INSNS: usize = 3;
const STRAY_PER: usize = 1000;

/// Whether `fam` takes GCC's switches (-fomit-frame-pointer, -fstack-protector, …).
fn gcc_like(fam: &str) -> bool {
    matches!(fam, "gcc" | "agbcc" | "clang" | "djgpp" | "lld")
}

fn frame_pointer(fam: &str, b: &Binary, shape: Option<&CodeShape>, recorded: &[String], level: Option<&str>) -> Finding {
    if let Some(f) = switch(recorded, &["-fomit-frame-pointer", "-fno-omit-frame-pointer"]) {
        let kept = f.starts_with("-fno-");
        return finding("frame_pointer", if kept { "kept" } else { "omitted" }, Some(f.clone()), "high", vec![format!("recorded switch {f}")]);
    }
    let Some(s) = shape.filter(|s| s.functions >= MIN_FUNCTIONS) else {
        return finding("frame_pointer", "unknown", None, "unknown", vec!["too little code could be decoded".into()]);
    };
    let r = ratio(s.frame_pointer, s.functions);
    let ev =
        vec![format!("{} of {} functions ({}) set up a frame pointer from the stack pointer", s.frame_pointer, s.functions, pct(s.frame_pointer, s.functions))];
    let msvc = fam == "msvc";
    let x64 = matches!(b.arch, Arch::X86_64);
    if r >= 0.7 {
        let flag = match (level, msvc) {
            (Some("none"), _) => None,
            (_, true) if !x64 => Some("/Oy-".to_string()),
            (_, false) if gcc_like(fam) => Some("-fno-omit-frame-pointer".to_string()),
            _ => None,
        };
        let words = if level == Some("none") { "kept (unoptimised code always keeps it)" } else { "kept" };
        return finding("frame_pointer", words, flag, "medium", ev);
    }
    if r <= 0.3 {
        let flag = if msvc && x64 {
            None
        } else if msvc {
            Some("/Oy (part of /O1 and /O2)".to_string())
        } else if gcc_like(fam) {
            Some("-fomit-frame-pointer (the default when optimising)".to_string())
        } else {
            None
        };
        let words = if msvc && x64 { "not used (x64 Windows code unwinds through tables)" } else { "omitted" };
        return finding("frame_pointer", words, flag, "medium", ev);
    }
    finding("frame_pointer", "mixed", None, "low", ev)
}

fn stack_protector(fam: &str, b: &Binary, data: &[u8], shape: Option<&CodeShape>, recorded: &[String]) -> Finding {
    if let Some(f) = switch(recorded, &["-fstack-protector", "-fno-stack-protector"]) {
        let on = !f.starts_with("-fno-");
        return finding("stack_protector", if on { "on" } else { "off" }, Some(f.clone()), "high", vec![format!("recorded switch {f}")]);
    }
    if b.format == Format::Pe && (fam == "msvc" || fam.is_empty()) {
        let cookie = security_cookie(b, data);
        let Some(s) = shape else {
            let words = if cookie.is_some() { "the program has a /GS cookie; which functions check it is unknown" } else { "unknown" };
            return finding("stack_protector", words, None, "unknown", vec!["the code couldn't be decoded".into()]);
        };
        return match cookie {
            Some(va) if s.cookie_checks > 0 => finding(
                "stack_protector",
                "/GS on",
                // The default only from Visual C++ 2005 (cl 14): Visual C++ .NET 2002 and 2003 add
                // the checks only when asked, as FDNY Firefighter's modules were.
                Some("/GS".into()),
                "medium",
                vec![
                    format!("{} of {} functions read the security cookie at {va:#x}", s.cookie_checks, s.functions),
                    "the static runtime checks it in its own functions too, so a few could be the runtime's".into(),
                ],
            ),
            Some(va) => finding("stack_protector", "/GS off", Some("/GS-".into()), "medium", vec![format!("no function reads the security cookie at {va:#x}")]),
            None => finding(
                "stack_protector",
                "/GS off, or a compiler older than /GS",
                Some("/GS-".into()),
                "low",
                vec!["the load configuration names no security cookie, and no check of one was found".into()],
            ),
        };
    }
    let named =
        b.imports.iter().map(|i| i.name.as_str()).chain(b.symbols.iter().map(|s| s.name.as_str())).any(|n| n == "__stack_chk_fail" || n == "__stack_chk_guard");
    match shape.filter(|s| s.functions >= MIN_FUNCTIONS) {
        Some(s) if s.stack_checks > 0 => {
            let r = ratio(s.stack_checks, s.functions);
            let ev = vec![format!("{} of {} functions ({}) call __stack_chk_fail", s.stack_checks, s.functions, pct(s.stack_checks, s.functions))];
            if r >= 0.9 {
                finding("stack_protector", "on, every function", Some("-fstack-protector-all".into()), "medium", ev)
            } else {
                finding(
                    "stack_protector",
                    "on, functions with arrays or address-taken locals",
                    Some("-fstack-protector-strong or -fstack-protector".into()),
                    "medium",
                    ev,
                )
            }
        }
        Some(s) => finding(
            "stack_protector",
            "off",
            // agbcc is GCC 2.9, from before the switch existed.
            (gcc_like(fam) && fam != "agbcc").then(|| "-fno-stack-protector (the default of most GCC and Clang builds)".into()),
            if named { "low" } else { "medium" },
            vec![format!("none of {} functions calls __stack_chk_fail{}", s.functions, if named { ", though the name is present" } else { "" })],
        ),
        None if named => finding("stack_protector", "on", Some("-fstack-protector (some form)".into()), "low", vec!["__stack_chk_fail is named".into()]),
        None => finding("stack_protector", "unknown", None, "unknown", vec!["the code couldn't be decoded".into()]),
    }
}

/// The /GS security cookie's address, from a PE's load configuration, or for a 32-bit program
/// whose linker didn't record it there, from the runtime's own check of it
/// ([`cookie_from_check`]).
pub fn security_cookie(b: &Binary, data: &[u8]) -> Option<u64> {
    let h = crate::pe::headers(data).ok()?;
    let (rva, size) = *h.data_dirs.get(10)?;
    if rva == 0 || size == 0 {
        return if h.pe32_plus { None } else { cookie_from_check(b, data) };
    }
    let off = h.rva_to_offset(rva)?;
    let (at, wide) = if h.pe32_plus { (0x58, 8) } else { (0x3c, 4) };
    let len = u32::from_le_bytes(data.get(off..off + 4)?.try_into().ok()?) as usize;
    if len < at + wide {
        return None;
    }
    let raw = data.get(off + at..off + at + wide)?;
    let va = if wide == 8 { u64::from_le_bytes(raw.try_into().ok()?) } else { u64::from(u32::from_le_bytes(raw.try_into().ok()?)) };
    (va != 0 && b.is_mapped(va)).then_some(va)
}

/// The cookie a 32-bit program's `__security_check_cookie` compares with: `cmp ecx, [cookie]`,
/// `jne`, `ret`. Visual C++ .NET 2002 (linker 7.0) had /GS but didn't name the cookie in the
/// load configuration, so FDNY Firefighter's /GS read as off. Only one address, compared so in
/// the program's code and mapped, counts.
fn cookie_from_check(b: &Binary, data: &[u8]) -> Option<u64> {
    cookie_check(b, data).map(|(cookie, _)| cookie)
}

/// A 32-bit program's `__security_check_cookie`: the cookie it compares with and where its check
/// starts (the first, if the runtime's is copied). A C function built with /GS reads the one and
/// calls the other, so a build of it beside the original's code links them there.
pub fn cookie_check(b: &Binary, data: &[u8]) -> Option<(u64, u64)> {
    const CHECK: [u8; 2] = [0x3b, 0x0d];
    const THEN: [u8; 3] = [0x75, 0x01, 0xc3];
    let mut found: Option<(u64, u64)> = None;
    for sec in b.sections.iter().filter(|s| s.exec) {
        let start = usize::try_from(sec.file_offset?).ok()?;
        let len = usize::try_from(sec.file_size).ok()?;
        let code = data.get(start..start.checked_add(len)?)?;
        for (i, w) in code.windows(9).enumerate() {
            if w.get(..2) == Some(&CHECK[..]) && w.get(6..) == Some(&THEN[..]) {
                let va = u64::from(u32::from_le_bytes(w.get(2..6)?.try_into().ok()?));
                if !b.is_mapped(va) || found.is_some_and(|(f, _)| f != va) {
                    return None;
                }
                found = found.or(Some((va, sec.addr + i as u64)));
            }
        }
    }
    found
}

fn control_flow(b: &Binary, shape: Option<&CodeShape>, recorded: &[String], x86: bool) -> Option<Finding> {
    if let Some(f) = switch(recorded, &["-fcf-protection"]) {
        return Some(finding("control_flow_protection", f.clone(), Some(f.clone()), "high", vec![format!("recorded switch {f}")]));
    }
    if b.mitigations.control_flow_guard == Some(true) {
        return Some(finding("control_flow_protection", "Control Flow Guard", Some("/guard:cf".into()), "high", vec!["the PE header sets GUARD_CF".into()]));
    }
    let s = shape.filter(|s| s.functions >= MIN_FUNCTIONS && x86)?;
    let r = ratio(s.endbr, s.functions);
    let ev = vec![format!("{} of {} functions ({}) start with endbr", s.endbr, s.functions, pct(s.endbr, s.functions))];
    Some(if r >= 0.5 {
        finding("control_flow_protection", "indirect-branch tracking (endbr at function starts)", Some("-fcf-protection".into()), "medium", ev)
    } else if s.endbr == 0 {
        finding("control_flow_protection", "none", None, "medium", ev)
    } else {
        finding("control_flow_protection", "some functions only", None, "low", ev)
    })
}

fn calling_convention(fam: &str, b: &Binary, data: &[u8], shape: Option<&CodeShape>, x86_32: bool) -> Finding {
    if x86_32 {
        let Some(s) = shape.filter(|s| s.returning >= MIN_FUNCTIONS) else {
            return finding("calling_convention", "unknown", None, "unknown", vec!["too few returning functions were decoded".into()]);
        };
        let r = ratio(s.callee_pops, s.returning);
        let ev =
            vec![format!("{} of {} returning functions ({}) pop their own arguments (ret n)", s.callee_pops, s.returning, pct(s.callee_pops, s.returning))];
        let msvc = fam == "msvc";
        return if r <= 0.1 {
            finding(
                "calling_convention",
                "cdecl: callers pop the arguments",
                Some(if msvc { "/Gd (the default)" } else { "the default (cdecl)" }.into()),
                "medium",
                ev,
            )
        } else if r >= 0.6 {
            finding("calling_convention", "stdcall: functions pop their own arguments", Some(if msvc { "/Gz" } else { "-mrtd" }.into()), "low", ev)
        } else {
            finding(
                "calling_convention",
                "cdecl by default, with functions that pop their own arguments (C++ methods' thiscall, or stdcall callbacks the code declares)",
                Some(if msvc { "/Gd (the default)" } else { "the default (cdecl)" }.into()),
                "low",
                ev,
            )
        };
    }
    let e = elf_flags(b, data);
    let (answer, flag, ev): (String, Option<String>, Vec<String>) = match (b.arch, e) {
        (Arch::X86_64, _) if b.format == Format::Pe => ("the Microsoft x64 convention (fixed by the platform)".into(), None, vec![]),
        (Arch::X86_64, _) => ("the System V AMD64 convention (fixed by the platform)".into(), None, vec![]),
        (Arch::Aarch64, _) => ("AAPCS64 (fixed by the platform)".into(), None, vec![]),
        (Arch::Arm, Some(f)) if f & 0x400 != 0 => {
            ("AAPCS, floating point in VFP registers".into(), Some("-mfloat-abi=hard".into()), vec![format!("e_flags {f:#x}: hard-float")])
        }
        (Arch::Arm, Some(f)) if f & 0x200 != 0 => {
            ("AAPCS, floating point in integer registers".into(), Some("-mfloat-abi=soft or softfp".into()), vec![format!("e_flags {f:#x}: soft-float")])
        }
        (Arch::PowerPc64 | Arch::PowerPc64El, Some(f)) if f & 3 == 2 => {
            ("64-bit ELF ABI v2".into(), Some("-mabi=elfv2".into()), vec![format!("e_flags {f:#x}")])
        }
        (Arch::PowerPc64 | Arch::PowerPc64El, Some(f)) if f & 3 == 1 => {
            ("64-bit ELF ABI v1 (function descriptors)".into(), Some("-mabi=elfv1".into()), vec![format!("e_flags {f:#x}")])
        }
        (Arch::RiscV32 | Arch::RiscV64, Some(f)) => {
            let fl = ["soft-float", "single-float", "double-float", "quad-float"][((f >> 1) & 3) as usize];
            let base = if matches!(b.arch, Arch::RiscV64) { "lp64" } else { "ilp32" };
            let suffix = ["", "f", "d", "q"][((f >> 1) & 3) as usize];
            (format!("RISC-V {fl} ABI"), Some(format!("-mabi={base}{suffix}")), vec![format!("e_flags {f:#x}")])
        }
        (Arch::Mips | Arch::MipsEl | Arch::Mips64 | Arch::Mips64El, Some(f)) => {
            let abi = if f & 0x20 != 0 {
                "n32"
            } else {
                match f & 0xf000 {
                    0x1000 => "o32",
                    0x2000 => "o64",
                    0x3000 => "eabi32",
                    0x4000 => "eabi64",
                    _ if matches!(b.arch, Arch::Mips64 | Arch::Mips64El) => "n64",
                    _ => "o32 (no ABI flag set)",
                }
            };
            (format!("MIPS {abi}"), Some(format!("-mabi={}", abi.split(' ').next().unwrap_or(abi))), vec![format!("e_flags {f:#x}")])
        }
        (Arch::PowerPc, _) => ("PowerPC SVR4/EABI (fixed by the platform)".into(), None, vec![]),
        _ => return finding("calling_convention", "unknown", None, "unknown", vec!["no header says, and only 32-bit x86 code shows it".into()]),
    };
    finding("calling_convention", answer, flag, "high", ev)
}

fn position_independence(b: &Binary, data: &[u8], recorded: &[String]) -> Finding {
    if let Some(f) = switch(recorded, &["-fPIC", "-fpic", "-fPIE", "-fpie", "-fno-pic", "-fno-PIC", "-fno-pie", "-fno-PIE"]) {
        return finding("position_independence", f.clone(), Some(f.clone()), "high", vec![format!("recorded switch {f}")]);
    }
    match b.format {
        Format::Pe => finding("position_independence", "not a compiler choice: Windows' loader relocates the code", None, "high", vec![]),
        Format::Elf => {
            if let Some(f) = elf_flags(b, data).filter(|_| matches!(b.arch, Arch::Mips | Arch::MipsEl | Arch::Mips64 | Arch::Mips64El)) {
                let ev = vec![format!("e_flags {f:#x}")];
                if f & 0x2 != 0 {
                    return finding("position_independence", "position-independent (PIC)", Some("-fPIC".into()), "high", ev);
                }
                if f & 0x4 != 0 {
                    return finding(
                        "position_independence",
                        "calls through the GOT, fixed addresses for its own data (CPIC)",
                        Some("-mabicalls -fno-pic".into()),
                        "high",
                        ev,
                    );
                }
            }
            let interp = b.info.get("interpreter");
            match (b.kind, interp, b.mitigations.pie) {
                ("relocatable", _, _) => finding("position_independence", "unknown: an object file shows it only once linked", None, "unknown", vec![]),
                (_, Some(i), Some(true)) => finding(
                    "position_independence",
                    "position-independent executable",
                    Some("-fPIE -pie".into()),
                    "high",
                    vec![format!("ET_DYN with an interpreter ({i})")],
                ),
                ("shared-library", None, _) => finding(
                    "position_independence",
                    "shared library: position-independent code",
                    Some("-fPIC -shared".into()),
                    "high",
                    vec!["ET_DYN without an interpreter".into()],
                ),
                ("executable", _, _) => finding("position_independence", "fixed-address executable", Some("-no-pie".into()), "high", vec!["ET_EXEC".into()]),
                _ => finding("position_independence", "unknown", None, "unknown", vec![format!("an ELF of kind {}", b.kind)]),
            }
        }
        _ => finding("position_independence", "unknown", None, "unknown", vec!["no header says".into()]),
    }
}

/// C++ frames found before /GX is named: fewer could be the runtime's own.
const CXX_FRAMES: usize = 8;

/// The functions of a 32-bit Windows program that register an exception frame
/// (`push <handler>; mov eax, fs:[0]`) whose handler is a C++ one, a thunk
/// `mov eax, <function's table>; jmp <frame handler>` that Microsoft's /GX gives each function
/// holding an object with a destructor. FDNY Firefighter's statically linked handler has no name,
/// so its 636 frames read as "unknown" and its C++ was built without /GX; C's own `__try`
/// frames (dinput8.dll's 131) push the runtime's handler instead.
fn cxx_handler_frames(b: &Binary, data: &[u8]) -> usize {
    const LOAD: [u8; 6] = [0x64, 0xa1, 0, 0, 0, 0];
    let at = |va: u64| {
        let s = b.sections.iter().find(|s| va >= s.addr && va - s.addr < s.file_size)?;
        usize::try_from(s.file_offset? + (va - s.addr)).ok()
    };
    let mut n = 0;
    for sec in b.sections.iter().filter(|s| s.exec) {
        let Some(start) = sec.file_offset.and_then(|o| usize::try_from(o).ok()) else { continue };
        let Some(code) = usize::try_from(sec.file_size).ok().and_then(|l| data.get(start..start.checked_add(l)?)) else { continue };
        for i in 5..code.len() {
            if !code[i..].starts_with(&LOAD) || code.get(i - 5) != Some(&0x68) {
                continue;
            }
            let Some(raw) = code.get(i - 4..i).and_then(|r| <[u8; 4]>::try_from(r).ok()) else { continue };
            if let Some(o) = at(u64::from(u32::from_le_bytes(raw)))
                && data.get(o) == Some(&0xb8)
                && data.get(o + 5) == Some(&0xe9)
            {
                n += 1;
            }
        }
    }
    n
}

fn exceptions(cat: &super::Catalogue, fam: &str, b: &Binary, data: &[u8]) -> Finding {
    let mut hits: Vec<(&super::ExceptionTell, String)> = Vec::new();
    for e in &cat.exception {
        if let Some(sym) = &e.symbol {
            let found = b.imports.iter().any(|i| &i.name == sym) || b.symbols.iter().any(|s| s.name == *sym || s.name.strip_prefix('_') == Some(sym.as_str()));
            if found {
                hits.push((e, format!("{sym} is imported or defined")));
            }
        }
        if let Some(sec) = &e.section
            && b.sections.iter().any(|s| s.name == *sec)
        {
            hits.push((e, format!("section {sec}")));
        }
    }
    let Some((first, _)) = hits.first() else {
        let frames = if b.format == Format::Pe && matches!(b.arch, Arch::X86) { cxx_handler_frames(b, data) } else { 0 };
        return match b.format {
            Format::Pe if frames >= CXX_FRAMES => finding(
                "exceptions",
                "C++ exception handling",
                Some("/GX".into()),
                "medium",
                vec![format!("{frames} functions register a frame whose handler is a C++ one (mov eax, <its table>; jmp <the frame handler>)")],
            ),
            // 32-bit Windows code registers its handlers at run time, and a statically linked
            // C++ frame handler carries no name, so finding none says nothing.
            Format::Pe if matches!(b.arch, Arch::X86) => finding(
                "exceptions",
                "unknown",
                None,
                "unknown",
                vec!["32-bit Windows code keeps no exception tables, and no handler is imported or named".into()],
            ),
            Format::Elf | Format::Pe => finding(
                "exceptions",
                "no exception or unwind tables",
                gcc_like(fam).then(|| "-fno-exceptions -fno-asynchronous-unwind-tables, or C built without unwind tables".into()),
                "low",
                vec!["none of the catalogue's exception sections or handlers is present".into()],
            ),
            _ => finding("exceptions", "unknown", None, "unknown", vec!["no section table to look in".into()]),
        };
    };
    let ev: Vec<String> = hits.iter().map(|(_, w)| w.clone()).collect();
    let also: Vec<&str> = hits.iter().skip(1).map(|(e, _)| e.answer.as_str()).filter(|a| *a != first.answer).collect();
    let answer = if also.is_empty() { first.answer.clone() } else { format!("{}; also {}", first.answer, also.join(", ")) };
    finding("exceptions", answer, Some(first.flag.clone()), "medium", ev)
}

/// The switch that picks Thumb or ARM for `fam`. agbcc has none: its `agbcc` program compiles
/// Thumb and `agbcc_arm` ARM, and it refuses `-mthumb`.
fn isa_switch(fam: &str, switch: &str) -> Option<String> {
    (fam != "agbcc").then(|| switch.to_string())
}

fn instruction_set(fam: &str, b: &Binary, shape: Option<&CodeShape>, recorded: &[String]) -> Finding {
    if let Some(f) = switch(recorded, &["-mthumb", "-marm"]) {
        return finding("instruction_set", if f == "-marm" { "ARM" } else { "Thumb" }, Some(f.clone()), "high", vec![format!("recorded switch {f}")]);
    }
    let (mut thumb, mut arm) = (0usize, 0usize);
    for s in b.symbols.iter().filter(|s| s.defined && s.kind == SymbolKind::Function && s.addr != 0 && b.is_exec(s.addr & !1)) {
        if s.addr & 1 == 1 {
            thumb += 1;
        } else {
            arm += 1;
        }
    }
    if thumb + arm >= MIN_FUNCTIONS {
        let ev = vec![format!("{thumb} Thumb and {arm} ARM function symbols (the low bit of the address)")];
        let r = ratio(thumb, thumb + arm);
        return if r >= 0.9 {
            finding("instruction_set", "Thumb", isa_switch(fam, "-mthumb"), "high", ev)
        } else if r <= 0.1 {
            finding("instruction_set", "ARM", isa_switch(fam, "-marm"), "high", ev)
        } else {
            finding(
                "instruction_set",
                "mostly Thumb with ARM functions, calling each other",
                isa_switch(fam, "-mthumb -mthumb-interwork, with some units -marm"),
                "high",
                ev,
            )
        };
    }
    match shape.map(|s| s.processor.as_str()) {
        Some("thumb") => finding("instruction_set", "Thumb", isa_switch(fam, "-mthumb"), "low", vec!["the decoder chose Thumb from the entry point".into()]),
        Some("arm") => finding("instruction_set", "ARM", isa_switch(fam, "-marm"), "low", vec!["the decoder chose ARM from the entry point".into()]),
        _ => finding("instruction_set", "unknown", None, "unknown", vec!["no function symbols say".into()]),
    }
}

fn isa_level(cat: &super::Catalogue, b: &Binary, data: &[u8], shape: Option<&CodeShape>, recorded: &[String]) -> Finding {
    if let Some(f) = switch(recorded, &["-mips", "-march="]) {
        return finding("isa_level", f.trim_start_matches('-').to_string(), Some(f.clone()), "high", vec![format!("recorded switch {f}")]);
    }
    let header = elf_flags(b, data).map(|f| {
        let names = ["mips1", "mips2", "mips3", "mips4", "mips5", "mips32", "mips64", "mips32r2", "mips64r2", "mips32r6", "mips64r6"];
        (f, names.get((f >> 28) as usize).copied())
    });
    // Each level's instructions the code uses. A level counts only when its instructions are
    // more than a stray few: a handful among many could be data decoded as code.
    let total = shape.map_or(0, |s| s.instructions);
    let mut attested: Vec<(&super::IsaInsn, usize)> = Vec::new();
    let mut ev = Vec::new();
    if let Some(s) = shape {
        for lvl in cat.isa_insn.iter().filter(|i| i.arch == "mips") {
            let used: Vec<(String, usize)> =
                lvl.mnemonics.iter().filter_map(|m| s.isa_instructions.get(m).map(|n| (m.clone(), *n))).filter(|(_, n)| *n > 0).collect();
            let n: usize = used.iter().map(|(_, n)| n).sum();
            if n == 0 {
                continue;
            }
            let list = used.iter().take(6).map(|(m, n)| format!("{m} ×{n}")).collect::<Vec<_>>().join(", ");
            if n >= MIN_ISA_INSNS && n * STRAY_PER >= total {
                ev.push(format!("{n} of {total} decoded instructions need {}: {list}", lvl.level));
                attested.push((lvl, n));
            } else {
                ev.push(format!("only {n} of {total} decoded instructions need {} ({list}): too few to count, they could be data decoded as code", lvl.level));
            }
        }
    }
    if let Some((f, Some(name))) = header {
        ev.insert(0, format!("e_flags {f:#x} names {name}: the highest level any linked object was built for, which some code may not use"));
        return finding("isa_level", name, Some(format!("-{name}")), "high", ev);
    }
    // MIPS32 is not a later MIPS III or IV: it drops their 64-bit instructions. Both in one
    // program means MIPS64 Release 2, or one of them is data decoded as code.
    let wide = attested.iter().any(|(l, _)| l.rank == 3 || l.rank == 4);
    let thirty_two = attested.iter().any(|(l, _)| l.rank >= 5);
    if wide && thirty_two {
        ev.push("instructions of both the 64-bit MIPS III/IV line and MIPS32 appear".into());
        return finding("isa_level", "unclear: MIPS64 Release 2, or some of the code is data", None, "low", ev);
    }
    match attested.iter().max_by_key(|(l, _)| l.rank) {
        Some((l, n)) => {
            finding("isa_level", format!("{} or later", l.level), Some(format!("-{}", l.level)), if *n >= 3 * MIN_ISA_INSNS { "medium" } else { "low" }, ev)
        }
        None if total > 0 => {
            ev.push("no level past MIPS I is attested".into());
            finding("isa_level", "mips1, or a later level whose instructions the code never needed", Some("-mips1".into()), "low", ev)
        }
        None => finding("isa_level", "unknown", None, "unknown", vec!["no header says and the code couldn't be decoded".into()]),
    }
}

fn suggested(f: &Flags, lv: Option<&OptLevels>, recorded: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let opt = f.finding("optimisation").and_then(|o| o.flag.clone()).or_else(|| lv.map(|l| l.speed.clone()));
    out.extend(opt);
    if let Some(fp) = f.finding("frame_pointer").and_then(|x| x.flag.clone()).filter(|x| x == "-fno-omit-frame-pointer" || x == "/Oy-") {
        out.push(fp);
    }
    // Cookie checks found: asked for by name, since Visual C++ before 2005 leaves them out by
    // default (FDNY's Genesis.dll: 722 of 1,391 functions exact with /GS, 703 without).
    if let Some(gs) = f.finding("stack_protector").and_then(|x| x.flag.clone()).filter(|x| x == "/GS") {
        out.push(gs);
    }
    // Microsoft's C++ exception switch changes every function that holds an object with a
    // destructor, so a frame handler found means the switch was on.
    if let Some(x) = f.finding("exceptions").and_then(|x| x.flag.as_deref()).filter(|x| x.starts_with("/GX") || x.starts_with("/EH")) {
        out.push(x.split_whitespace().next().unwrap_or_default().to_string());
    }
    for aspect in ["instruction_set", "isa_level"] {
        if let Some(x) = f.finding(aspect).filter(|x| x.confidence != "unknown").and_then(|x| x.flag.clone()) {
            out.push(x.split_whitespace().next().unwrap_or_default().to_string());
        }
    }
    if !recorded.is_empty() {
        // The recorded line holds more than the tells name.
        for s in recorded.iter().filter(|s| !s.starts_with("-O") && !s.starts_with("-g") && !s.starts_with("-I") && !s.starts_with("-D")) {
            if !out.contains(s) {
                out.push(s.clone());
            }
        }
    }
    out
}

/// Flag sets to try for `family`, best first: the suggested set, then each optimisation level
/// in its place, then those with the frame pointer the other way. At most `max` (and
/// [`MAX_CANDIDATES`]).
pub fn candidates(family: &str, flags: &Flags, max: usize) -> Vec<Vec<String>> {
    let max = max.min(MAX_CANDIDATES);
    let mut out: Vec<Vec<String>> = Vec::new();
    let mut add = |v: Vec<String>| {
        if !v.is_empty() && !out.contains(&v) {
            out.push(v);
        }
    };
    add(flags.suggested.clone());
    let Some(l) = levels(family) else { return out.into_iter().take(max).collect() };
    let all_levels: Vec<String> = ["none", "light", "speed", "size"].iter().filter_map(|x| level_flag(l, x)).collect();
    let is_level = |s: &String| all_levels.iter().any(|l| l.split_whitespace().next() == Some(s.as_str())) || s.starts_with("-O") || s.starts_with("/O");
    let rest: Vec<String> = flags.suggested.iter().filter(|s| !is_level(s)).cloned().collect();
    for lvl in &all_levels {
        let mut v = vec![lvl.split_whitespace().next().unwrap_or(lvl).to_string()];
        v.extend(rest.iter().cloned());
        add(v);
    }
    // The frame pointer the other way: only for compilers that have a switch for it.
    if family != "msvc" && !gcc_like(family) {
        return out.into_iter().take(max).collect();
    }
    let fp_flag = if family == "msvc" { "/Oy-" } else { "-fno-omit-frame-pointer" };
    let fp_off = if family == "msvc" { None } else { Some("-fomit-frame-pointer") };
    for lvl in all_levels.iter().filter(|x| !x.starts_with("/Od") && !x.starts_with("-O0")) {
        let base = lvl.split_whitespace().next().unwrap_or(lvl).to_string();
        let mut with: Vec<String> = vec![base.clone()];
        with.extend(rest.iter().filter(|s| s.as_str() != fp_flag).cloned());
        if rest.iter().any(|s| s == fp_flag) {
            if let Some(off) = fp_off {
                with.push(off.into());
            }
        } else {
            with.push(fp_flag.into());
        }
        add(with);
    }
    out.into_iter().take(max).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shape(functions: usize) -> CodeShape {
        CodeShape {
            processor: "x86_64".into(),
            functions,
            instructions: functions * 30,
            starts: functions,
            returning: functions,
            register_arguments: true,
            ..CodeShape::default()
        }
    }

    fn elf(arch: object::Architecture) -> (Binary, Vec<u8>) {
        let mut o = object::write::Object::new(object::BinaryFormat::Elf, arch, object::Endianness::Little);
        let text = o.section_id(object::write::StandardSection::Text);
        o.append_section_data(text, &[0x90; 16], 4);
        let bytes = o.write().unwrap();
        (crate::binary::parse_binary(&bytes).unwrap(), bytes)
    }

    #[test]
    fn a_producers_switches_keep_only_those_that_shape_code() {
        let p = "GNU C17 13.3.0 -mtune=generic -march=x86-64 -g -gdwarf-4 -O2 -I/inc -DNDEBUG -Wall -fno-omit-frame-pointer -ffile-prefix-map=/a=/b -c -o x.o -fstack-protector-strong";
        assert_eq!(codegen_switches(&recorded_switches(p)), ["-mtune=generic", "-march=x86-64", "-O2", "-fno-omit-frame-pointer", "-fstack-protector-strong"]);
        assert!(codegen_switches(&recorded_switches("clang version 17.0.1")).is_empty());
    }

    /// A PE whose Rich header counts `entries` (product id, build, count), key 0.
    fn pe_with_rich(entries: &[(u16, u16, u32)]) -> (Binary, Vec<u8>) {
        let mut d = crate::vb6::tests::image(&[0xC3; 16], 0x1000);
        let mut rich = b"DanS".to_vec();
        rich.extend_from_slice(&[0; 12]);
        for &(id, build, count) in entries {
            rich.extend_from_slice(&((u32::from(id) << 16) | u32::from(build)).to_le_bytes());
            rich.extend_from_slice(&count.to_le_bytes());
        }
        rich.extend_from_slice(b"Rich    ");
        assert!(0x40 + rich.len() <= 0x80);
        d[0x40..0x40 + rich.len()].copy_from_slice(&rich);
        (crate::binary::parse_binary(&d).unwrap(), d)
    }

    /// Cookie checks found are asked for with /GS, which Visual C++ .NET 2002 leaves off unless
    /// given; none found asks for nothing more.
    #[test]
    fn found_cookie_checks_are_asked_for_by_name() {
        let with = |answer: &str, flag: &str| Flags {
            findings: vec![
                finding("optimisation", "optimised", Some("/O2".into()), "medium", Vec::new()),
                finding("stack_protector", answer, Some(flag.into()), "medium", Vec::new()),
            ],
            ..Flags::default()
        };
        assert_eq!(suggested(&with("/GS on", "/GS"), None, &[]), ["/O2", "/GS"]);
        assert_eq!(suggested(&with("/GS off", "/GS-"), None, &[]), ["/O2"]);
    }

    /// C++ frames found in the code ask for /GX, though the frame handler has no name; C's own
    /// `__try` frames, whose handler is the runtime's, don't.
    #[test]
    fn cxx_exception_frames_ask_for_gx() {
        let program = |body: &[u8]| {
            let mut d = crate::vb6::tests::image(body, 0x1000);
            let flags = 0x80 + 24 + 0xE0 + 36;
            d[flags..flags + 4].copy_from_slice(&0x6000_0020u32.to_le_bytes());
            (crate::binary::parse_binary(&d).unwrap(), d)
        };
        let code = |handler: &[u8]| {
            // The handler at 0x401000, then frames pushing it.
            let mut body = handler.to_vec();
            body.resize(0x20, 0x90);
            for _ in 0..CXX_FRAMES {
                body.extend([0x68, 0x00, 0x10, 0x40, 0x00, 0x64, 0xa1, 0, 0, 0, 0, 0x50]);
            }
            body
        };
        let (b, d) = program(&code(&[0xb8, 0x00, 0x20, 0x40, 0x00, 0xe9, 0, 0, 0, 0]));
        assert_eq!(cxx_handler_frames(&b, &d), CXX_FRAMES);
        let (b, d) = program(&code(&[0x55, 0x8b, 0xec, 0x90, 0x90, 0x90]));
        assert_eq!(cxx_handler_frames(&b, &d), 0, "a C handler isn't a C++ one");
    }

    /// A 32-bit program whose linker didn't name the /GS cookie in a load configuration (Visual
    /// C++ .NET 2002's) still has one: the runtime's check compares with it. Two different
    /// addresses so compared name none.
    #[test]
    fn a_cookie_no_load_configuration_names_is_found_from_its_check() {
        let check = |cookie: u32| {
            let mut c = vec![0x3b, 0x0d];
            c.extend_from_slice(&cookie.to_le_bytes());
            c.extend_from_slice(&[0x75, 0x01, 0xc3]);
            c
        };
        let program = |body: &[u8]| {
            let mut d = crate::vb6::tests::image(body, 0x1000);
            // The code section is code, executable and readable.
            let flags = 0x80 + 24 + 0xE0 + 36;
            d[flags..flags + 4].copy_from_slice(&0x6000_0020u32.to_le_bytes());
            (crate::binary::parse_binary(&d).unwrap(), d)
        };
        let mut body = vec![0x90; 0x40];
        body.extend(check(0x40_1100));
        let (b, d) = program(&body);
        assert_eq!(security_cookie(&b, &d), Some(0x40_1100));
        let (_, at) = cookie_check(&b, &d).unwrap();
        assert!(at > b.sections.iter().find(|s| s.exec).unwrap().addr, "the check starts where it is, past the nops");
        body.extend(check(0x40_1180));
        let (b, d) = program(&body);
        assert_eq!(security_cookie(&b, &d), None, "two cookies is no cookie");
        let (b, d) = program(&[0xC3; 16]);
        assert_eq!(security_cookie(&b, &d), None);
    }

    #[test]
    fn link_time_code_generation_is_told_from_the_rich_header_and_lto_from_renamed_symbols() {
        let cat = catalogue().unwrap();
        let (b, d) = pe_with_rich(&[(0x108, 30_000, 40), (0x102, 30_000, 1)]);
        let f = whole_program(cat, &b, &d).expect("LTCG objects are counted");
        assert_eq!(f.flag.as_deref(), Some("/GL (link /LTCG)"));
        let (b, d) = pe_with_rich(&[(0x104, 30_000, 40), (0x102, 30_000, 1)]);
        assert!(whole_program(cat, &b, &d).is_none(), "ordinary objects aren't whole-program");
        // A program built with /GL alone still names its compiler: its objects are LTCG ones.
        let (b, d) = pe_with_rich(&[(0x109, 30_159, 40), (0x102, 30_159, 1)]);
        let t = crate::toolchain::identify(&b, &d, &[]).unwrap();
        assert_eq!(t.compiler.as_ref().map(|c| (c.family.as_str(), c.name.as_str())), Some(("msvc", "Microsoft Visual C++")));

        let mut o = object::write::Object::new(object::BinaryFormat::Elf, object::Architecture::X86_64, object::Endianness::Little);
        let text = o.section_id(object::write::StandardSection::Text);
        let at = o.append_section_data(text, &[0x90; 16], 4);
        for name in ["helper.lto_priv.0", "main"] {
            o.add_symbol(object::write::Symbol {
                name: name.as_bytes().to_vec(),
                value: at,
                size: 8,
                kind: object::SymbolKind::Text,
                scope: object::SymbolScope::Compilation,
                weak: false,
                section: object::write::SymbolSection::Section(text),
                flags: object::SymbolFlags::None,
            });
        }
        let bytes = o.write().unwrap();
        let b = crate::binary::parse_binary(&bytes).unwrap();
        assert_eq!(whole_program(cat, &b, &bytes).and_then(|f| f.flag), Some("-flto".into()));
    }

    #[test]
    fn the_catalogue_names_every_level_a_family_lists() {
        let cat = catalogue().unwrap();
        let known = ["none", "light", "speed", "size"];
        for o in &cat.optimisation {
            assert!(o.tail_calls_at.iter().all(|l| known.contains(&l.as_str()) && level_flag(o, l).is_some()), "{:?}", o.families);
        }
    }

    #[test]
    fn gccs_recorded_switches_name_the_level_over_the_shape() {
        let (b, d) = elf(object::Architecture::X86_64);
        let mut s = shape(100);
        s.unoptimised_looking = 90;
        let f = judge(&b, &d, &["GNU C17 13.3.0 -mtune=generic -g -O2 -fstack-protector-strong".into()], Some("gcc"), Some(&s)).unwrap();
        let o = f.finding("optimisation").unwrap();
        assert_eq!((o.flag.as_deref(), o.confidence.as_str()), (Some("-O2"), "high"));
        assert!(o.evidence.iter().any(|e| e.contains("shape alone says: -O0")), "the shape's own answer is kept beside it");
        assert_eq!(f.finding("stack_protector").unwrap().flag.as_deref(), Some("-fstack-protector-strong"));
        assert!(f.suggested.starts_with(&["-O2".to_string()]));
    }

    #[test]
    fn spilled_code_is_unoptimised_and_mixed_code_is_not_named() {
        let (b, d) = elf(object::Architecture::X86_64);
        let mut s = shape(100);
        s.unoptimised_looking = 80;
        let o = judge(&b, &d, &[], Some("gcc"), Some(&s)).unwrap();
        assert_eq!(o.finding("optimisation").unwrap().flag.as_deref(), Some("-O0"));
        s.unoptimised_looking = 40;
        let o = judge(&b, &d, &[], Some("gcc"), Some(&s)).unwrap();
        assert_eq!(o.finding("optimisation").unwrap().confidence, "unknown");
    }

    /// GCC on x86 aligns function starts only at -O2; with tail calls and no alignment it is -Os,
    /// with neither -O1. Clang aligns at every level, so the same shape names no level for it.
    #[test]
    fn alignment_and_tail_calls_separate_gccs_levels_on_x86_only() {
        let (b, d) = elf(object::Architecture::X86_64);
        let mut s = shape(100);
        s.tail_calls = 10;
        s.aligned_16 = 80;
        let level = |s: &CodeShape, fam: &str| judge(&b, &d, &[], Some(fam), Some(s)).unwrap().finding("optimisation").unwrap().flag.clone();
        assert_eq!(level(&s, "gcc").as_deref(), Some("-O2"));
        s.aligned_16 = 8;
        assert_eq!(level(&s, "gcc").as_deref(), Some("-Os"));
        s.tail_calls = 0;
        assert_eq!(level(&s, "gcc").as_deref(), Some("-O1"));
        s.tail_calls = 10;
        assert_eq!(level(&s, "clang"), None);
        // Unrolled loops, or none found, name no level: the count is evidence only.
        s.loops = 200;
        assert_eq!(level(&s, "clang"), None);
        s.unrolled_loops = 3;
        assert_eq!(level(&s, "clang"), None);
        assert_eq!(level(&s, "msvc"), None);
        let (arm, ad) = elf(object::Architecture::Aarch64);
        s.unrolled_loops = 0;
        s.aligned_16 = 80;
        assert_eq!(
            judge(&arm, &ad, &[], Some("gcc"), Some(&s)).unwrap().finding("optimisation").unwrap().flag,
            None,
            "alignment isn't GCC's level tell off x86"
        );
    }

    #[test]
    fn a_mips_header_names_its_level_and_code_alone_says_at_least() {
        let (b, d) = elf(object::Architecture::Mips);
        let mut s = shape(50);
        s.processor = "mips".into();
        s.isa_instructions.insert("beql".into(), 4);
        s.isa_instructions.insert("dsll32".into(), 1);
        let f = judge(&b, &d, &[], None, Some(&s)).unwrap();
        let l = f.finding("isa_level").unwrap();
        assert_eq!(l.confidence, "high", "the ELF header's level wins: {l:?}");
        assert!(l.evidence.iter().any(|e| e.contains("mips3")));
    }

    /// IDO refuses a 64-bit level for 32-bit code, so none is suggested to it; GCC still gets it.
    #[test]
    fn ido_is_never_told_a_64_bit_level_for_32_bit_code() {
        let (mut b, d) = elf(object::Architecture::Mips);
        b.format = Format::Raw;
        let mut s = shape(50);
        s.processor = "mips".into();
        s.instructions = 100_000;
        s.isa_instructions.insert("dsll32".into(), 300);
        s.isa_instructions.insert("ld".into(), 300);
        let level = |fam: &str| judge(&b, &d, &[], Some(fam), Some(&s)).unwrap().finding("isa_level").unwrap().clone();
        let ido = level("ido");
        assert_eq!(ido.flag, None, "{ido:?}");
        assert!(ido.evidence.iter().any(|e| e.contains("IDO")));
        assert!(level("gcc").flag.is_some_and(|f| f.starts_with("-mips3") || f.starts_with("-mips4")));
    }

    /// A few stray instructions don't raise the level, and MIPS32 beside MIPS III isn't "later".
    #[test]
    fn mips_code_alone_needs_more_than_strays_and_doesnt_chain_mips32_after_mips3() {
        let (mut b, d) = elf(object::Architecture::Mips);
        b.format = Format::Raw;
        let mut s = shape(50);
        s.processor = "mips".into();
        s.instructions = 100_000;
        s.isa_instructions.insert("beql".into(), 400);
        s.isa_instructions.insert("synci".into(), 6);
        let level = |s: &CodeShape| judge(&b, &d, &[], None, Some(s)).unwrap().finding("isa_level").unwrap().clone();
        let l = level(&s);
        assert_eq!(l.flag.as_deref(), Some("-mips2"), "{l:?}");
        assert!(l.evidence.iter().any(|e| e.contains("too few")));
        s.isa_instructions.insert("dsll32".into(), 300);
        s.isa_instructions.insert("madd".into(), 300);
        let l = level(&s);
        assert_eq!((l.flag.as_deref(), l.confidence.as_str()), (None, "low"), "{l:?}");
    }

    /// GCC's switches aren't named for compilers that don't take them.
    #[test]
    fn gcc_switches_are_named_only_for_gcc_like_compilers() {
        let (b, d) = elf(object::Architecture::PowerPc);
        let s = shape(100);
        let flag = |fam: &str, aspect: &str| judge(&b, &d, &[], Some(fam), Some(&s)).unwrap().finding(aspect).unwrap().flag.clone();
        for fam in ["codewarrior", "ido", ""] {
            for aspect in ["frame_pointer", "stack_protector", "exceptions"] {
                let x = flag(fam, aspect);
                assert!(x.as_deref().is_none_or(|g| !g.starts_with("-f")), "{fam} {aspect}: {x:?}");
            }
        }
        assert!(flag("gcc", "stack_protector").is_some_and(|g| g.starts_with("-fno-stack-protector")));
        assert!(flag("gcc", "exceptions").is_some_and(|g| g.starts_with("-fno-exceptions")));
        assert_eq!(flag("agbcc", "stack_protector"), None, "GCC 2.9 has no stack protector switch");
    }

    /// 32-bit Windows code has no exception tables to find, so finding none says nothing.
    #[test]
    fn a_32_bit_windows_program_without_a_named_handler_has_unknown_exceptions() {
        // Exceptions read only the format, the processor, sections and names.
        let (mut b, d) = elf(object::Architecture::I386);
        (b.format, b.arch) = (Format::Pe, Arch::X86);
        let f = judge(&b, &d, &[], Some("msvc"), Some(&shape(20))).unwrap();
        let x = f.finding("exceptions").unwrap();
        assert_eq!((x.answer.as_str(), x.flag.as_deref()), ("unknown", None));
    }

    /// agbcc refuses -mthumb (its programs pick the instruction set), so it is never suggested
    /// for it; GCC gets the switch.
    #[test]
    fn agbcc_gets_no_instruction_set_switch() {
        let (b, d) = elf(object::Architecture::Arm);
        let mut s = shape(100);
        s.processor = "thumb".into();
        let agbcc = judge(&b, &d, &[], Some("agbcc"), Some(&s)).unwrap();
        assert_eq!(agbcc.finding("instruction_set").unwrap().answer, "Thumb");
        assert!(!agbcc.suggested.iter().any(|f| f.starts_with("-mthumb") || f.starts_with("-marm")), "{:?}", agbcc.suggested);
        let gcc = judge(&b, &d, &[], Some("gcc"), Some(&s)).unwrap();
        assert!(gcc.suggested.contains(&"-mthumb".to_string()), "{:?}", gcc.suggested);
    }

    #[test]
    fn candidates_start_with_the_suggestion_and_stay_bounded_and_distinct() {
        let f = Flags { suggested: vec!["-O2".into(), "-mthumb".into()], ..Flags::default() };
        let c = candidates("gcc", &f, 99);
        assert_eq!(c[0], vec!["-O2".to_string(), "-mthumb".to_string()]);
        assert!(c.len() <= MAX_CANDIDATES && c.iter().all(|v| v.contains(&"-mthumb".to_string())));
        assert!(c.iter().any(|v| v[0] == "-O0") && c.iter().any(|v| v[0] == "-Os"));
        let mut seen = c.clone();
        seen.dedup();
        assert_eq!(seen.len(), c.len());
        assert!(candidates("nobody", &Flags::default(), 4).is_empty());
        // CodeWarrior has no GCC frame-pointer switch: it would only fail to compile.
        let cw = candidates("codewarrior", &Flags { suggested: vec!["-O4,p".into()], ..Flags::default() }, 16);
        assert!(!cw.is_empty() && cw.iter().flatten().all(|f| !f.starts_with("-f")), "{cw:?}");
    }

    #[test]
    fn a_damaged_file_is_judged_or_refused_never_a_panic() {
        let (_, d) = elf(object::Architecture::X86_64);
        let s = shape(20);
        for cut in (0..d.len()).step_by(5) {
            if let Ok(b) = crate::binary::parse_binary(&d[..cut]) {
                let _ = judge(&b, &d[..cut], &["GNU C -O".into(), "-".into()], Some("gcc"), Some(&s));
            }
        }
        let mut pe = craft_anything_testkit::pe64();
        for i in (0..pe.len()).step_by(3) {
            pe[i] ^= 0x5a;
            if let Ok(b) = crate::binary::parse_binary(&pe) {
                let _ = judge(&b, &pe, &[], Some("msvc"), Some(&s));
                let _ = security_cookie(&b, &pe);
            }
        }
    }
}

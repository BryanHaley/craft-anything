//! Running one routine of a program on an emulated CPU (`craft_anything_engines::emulate`): from
//! the arguments given to what it returns and writes, without running the program. High accuracy
//! mode takes its routine cases from here (`how: "emulated"`).

use super::native_common::{ev, hex, native, params_json, resolve_function, select_document, spec};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_engines::emulate::{self, Answer, Call, Cpu, Region};
use craft_anything_evidence::{Confidence, Limitation, Location, ToolError};
use craft_anything_formats::{Arch, Format};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::time::Duration;

/// Instructions a run may take unless asked for more, and the most it may ask for.
pub const STEPS: usize = 1_000_000;
pub const MAX_STEPS: usize = 50_000_000;
/// Milliseconds a run may take unless asked for more, and the most.
pub const TIMEOUT_MS: u64 = 5_000;
pub const MAX_TIMEOUT_MS: u64 = 60_000;

pub fn specs() -> Vec<ToolSpec> {
    vec![spec(
        "native_function_emulate",
        "Run a routine on an emulated CPU",
        "Run one function of the program on an emulated CPU, without running the program: its memory is loaded as the loader would, the function is called with `args` in its CPU's calling convention, and it runs until it returns (or max_steps / timeout_ms). Calls to imports stop it, unless `imports` says what each returns ({\"__vbaFpI2\": {\"return\": 5, \"pops\": 0}}). Returns the return value, the x87 st0 for a float, the memory it wrote and any `watch` memory. Set `registers` and `memory` first when the routine reads globals or registers. For high accuracy mode's routine cases (how: emulated). x86, x86-64, ARM, ARM64 and RISC-V (64-bit) on our CPU emulator; 68k (a classic Mac ROM, System file, INIT or application) in an emulated Macintosh SE/30 through qvm, which boots for each run (some seconds), runs the routine with the ROM's traps and low memory there, and returns D0 and the registers.",
        "Run one part of the program on its own, with inputs you choose, to see what it gives back.",
        Toolset::Native,
        Effects::READ_ONLY.union(Effects::CARRIES_TARGET_CONTENT),
        Requires::Target,
        schema_of::<EmulateParams>,
        native_function_emulate,
    )]
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EmulateParams {
    /// Open target (document) to use; the active one when omitted.
    #[serde(default)]
    pub document: Option<String>,
    /// The function (name or address).
    #[serde(alias = "address")]
    pub function: String,
    /// Its arguments, in order: numbers (negative ones as two's complement) or 0x-hex.
    #[serde(default)]
    pub args: Vec<Value>,
    /// Registers to set first, by name (`ecx` for a `this` pointer, `x9`…).
    #[serde(default)]
    pub registers: BTreeMap<String, Value>,
    /// Memory to set first: address (0x-hex) and bytes as hex. Any address works: one outside the
    /// program (a test buffer, a device register block) is mapped for it.
    #[serde(default)]
    pub memory: Vec<MemorySet>,
    /// What imports return when called, by name; one not listed stops the run there.
    #[serde(default)]
    pub imports: BTreeMap<String, ImportAnswer>,
    /// Memory to read back after the run.
    #[serde(default)]
    pub watch: Vec<Watch>,
    /// The most instructions to run (1 000 000 unless set; 50 000 000 at most).
    #[serde(default)]
    pub max_steps: Option<usize>,
    /// The most milliseconds to run (5 000 unless set; 60 000 at most).
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MemorySet {
    pub address: String,
    /// The bytes, as hex (`2a000000`).
    pub hex: String,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ImportAnswer {
    /// What it returns (in eax / rax / r0 / x0).
    #[serde(rename = "return", default)]
    pub ret: Option<Value>,
    /// Bytes of arguments it takes off the stack (stdcall), 0 unless set.
    #[serde(default)]
    pub pops: u32,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Watch {
    pub address: String,
    /// Bytes to read (4096 at most).
    pub size: usize,
}

/// A number as JSON gives it: an integer (a negative one as two's complement), a float's bits
/// for an f32-sized slot are not guessed, or 0x-hex text.
fn number(v: &Value, what: &str) -> Result<u64, ToolError> {
    let bad = || ToolError::invalid(format!("{what} must be a whole number (negative ones too) or 0x-hex, not {v}"));
    match v {
        Value::Number(n) => n
            .as_u64()
            .or_else(|| n.as_i64().map(|i| i as u64))
            // A whole number written as a float (models write 4096.0).
            .or_else(|| n.as_f64().filter(|f| f.fract() == 0.0 && f.abs() < 9.0e15).map(|f| f as i64 as u64))
            .ok_or_else(bad),
        // "-4096" (the xv6 builder's growproc case): two's complement, as the register holds it.
        Value::String(s) if s.trim().starts_with('-') => {
            let rest = s.trim().trim_start_matches('-');
            let magnitude = rest.parse::<u64>().ok().or_else(|| super::parse_address(rest).ok()).ok_or_else(bad)?;
            Ok(0u64.wrapping_sub(magnitude))
        }
        Value::String(s) => super::parse_address(s).map_err(|_| bad()),
        Value::Bool(b) => Ok(u64::from(*b)),
        _ => Err(bad()),
    }
}

fn cpu_of(arch: Arch, bits: u8, format: Format, arch_name: &str) -> Option<Cpu> {
    // Older callers may still pass RISC-V as `other` with its name.
    if arch == Arch::RiscV64 || arch == Arch::Other && arch_name.eq_ignore_ascii_case("riscv64") {
        return Some(Cpu::Riscv64);
    }
    Some(match (arch, bits) {
        (Arch::X86, _) => Cpu::X86,
        (Arch::X86_64, _) if matches!(format, Format::Pe) => Cpu::X64Windows,
        (Arch::X86_64, _) => Cpu::X64SysV,
        (Arch::Arm, _) => Cpu::Arm,
        (Arch::Aarch64, _) => Cpu::Arm64,
        _ => return None,
    })
}

/// A classic Mac's 68k routine, run in an emulated Macintosh through qvm: a ROM's in an SE/30
/// booting that ROM, a System file's, INIT's or application's copied into an SE/30's RAM.
/// Why an address can't be run: it isn't in the code of the program as it's open now. Says where
/// that code is, and, when it's a classic Mac ROM opened somewhere else, how to open it where it
/// runs.
fn not_in_code(a: u64, bin: &craft_anything_formats::Binary, path: &std::path::Path) -> ToolError {
    let code: Vec<_> = bin.sections.iter().filter(|s| s.exec && s.size > 0).collect();
    let span = match (code.iter().map(|s| s.addr).min(), code.iter().map(|s| s.addr.saturating_add(s.size)).max()) {
        (Some(lo), Some(hi)) => format!("its code is at {lo:#x}..{hi:#x}"),
        _ => format!("it's loaded at {:#x}", bin.image_base),
    };
    let mac_rom = (0x4080_0000..0x4100_0000).contains(&a) && bin.image_base != 0x4080_0000;
    let how = if mac_rom {
        format!(
            "{a:#x} is in a Mac ROM's own address space: open the ROM there (core_target_open with path {}, format raw-binary, architecture m68k, entry_point 0x40800000, os mac), then run it again.",
            path.display()
        )
    } else {
        "Give an address inside the program's code, or a function's name (native_functions_search finds it).".to_string()
    };
    ToolError::invalid(format!("{a:#x} isn't in this program's code as it's open now: {span}."))
        .with_remediation(how)
        .with_details(json!({"reason": "address_not_in_code", "address": format!("{a:#x}"), "image_base": format!("{:#x}", bin.image_base)}))
}

fn mac_emulate(ctx: &mut Ctx<'_>, p: &EmulateParams) -> Result<ToolOutput, ToolError> {
    use craft_anything_engines::qvm;
    let (call, name, q) = {
        let settings = &ctx.session.settings;
        let program = settings.engine_path(qvm::ID).ok_or_else(|| {
            ToolError::unsupported("Running 68k code needs qvm, which runs it in an emulated Macintosh (MAME's SE/30), and it isn't set up.").with_remediation(
                "Set Settings → Engines → qvm to the qvm program or the folder of a qvm checkout, and engines.mame_roms to the folder of MAME's ROM sets (settings_set).",
            )
        })?;
        let home = settings.qvm_home();
        let rompath = settings.engines.mame_roms.clone().or_else(|| std::env::var_os("QVM_ROMPATH").map(Into::into));
        let st = native(ctx)?;
        let t = ctx.session.active()?;
        let bin = &st.img.bin;
        // Any address in code: a ROM routine our engine didn't find as a function (reached only
        // through the trap table) runs from where it says.
        let (entry, fname) = match super::parse_address(&p.function) {
            Ok(a) if bin.is_exec(a) => (a, st.prog.functions.get(&a).map_or_else(|| format!("the routine at {a:#x}"), |f| f.name.clone())),
            // An address outside the code as it's open now: the ROM opened at another address (the
            // run reopens it as it starts). The System 6 builder was told "No function named or
            // at 0x4080eea2" eight times for routines that ran once it was opened at its own.
            Ok(a) if !st.prog.functions.contains_key(&a) && st.prog.function_containing(a).is_none() => {
                return Err(not_in_code(a, bin, &t.target.path));
            }
            _ => {
                let f = resolve_function(t, &st.prog, &p.function)?;
                (f.entry, f.name.clone())
            }
        };
        let (machine, load) = match bin.format {
            // An SE/30 ROM, opened as one or as raw Mac code at its own address (the System 6
            // builder opened it raw and was refused).
            Format::MacRom | Format::Raw
                if bin.image_base == 0x4080_0000 && craft_anything_formats::m68k_load::mac_rom_base(&t.target.bytes) == Some(0x4080_0000) =>
            {
                let rom = qvm::rom_file(&home, &t.target.path, &t.target.bytes, &t.target.sha256)
                    .map_err(|e| ToolError::internal(format!("The ROM couldn't be kept for qvm: {e}")))?;
                (qvm::Machine::Se30WithRom(rom), None)
            }
            Format::MacRom => {
                return Err(ToolError::unsupported(format!(
                    "This ROM sits at {:#x}; qvm runs routines in an SE/30, whose ROM is at 0x40800000 (the Mac II family's).",
                    bin.image_base
                )));
            }
            // Any other raw 68k code (a code resource saved on its own, a routine cut out of a
            // program) is copied into RAM and run there, as a resource's is.
            Format::MacResources | Format::Raw => {
                let s = bin
                    .sections
                    .iter()
                    .find(|s| entry >= s.addr && entry < s.addr.saturating_add(s.size))
                    .ok_or_else(|| ToolError::invalid("The routine isn't in any of the program's code."))?;
                let code = st.img.read(s.addr, usize::try_from(s.file_size).unwrap_or(0)).map(<[u8]>::to_vec).unwrap_or_default();
                (qvm::Machine::Se30, Some((s.addr, code)))
            }
            other => {
                return Err(ToolError::unsupported(format!(
                    "Running 68k code works for classic Mac ROMs, resource files and raw code; this is {}.",
                    other.plain()
                )));
            }
        };
        let long = |v: &Value, what: &str| number(v, what).map(|n| n as u32);
        let args = p.args.iter().enumerate().map(|(i, v)| long(v, &format!("args[{i}]"))).collect::<Result<Vec<_>, _>>()?;
        let registers = p.registers.iter().map(|(k, v)| long(v, &format!("registers.{k}")).map(|n| (k.clone(), n))).collect::<Result<Vec<_>, _>>()?;
        if let Some(bad) = registers.iter().find(|(k, _)| qvm::register_name(k).is_none()) {
            return Err(ToolError::invalid(format!("{} isn't a 68k register: use d0-d7, a0-a7 (or sp) and sr.", bad.0)));
        }
        let memory = p
            .memory
            .iter()
            .map(|m| {
                let at = super::parse_address(&m.address)?;
                let given = m.hex.trim().trim_start_matches("0x").replace([' ', '_'], "");
                hex::decode(&given).map(|b| (at, b)).map_err(|e| ToolError::invalid(format!("memory at {}: the bytes aren't hex ({e})", m.address)))
            })
            .collect::<Result<Vec<_>, ToolError>>()?;
        let watch = p.watch.iter().map(|w| super::parse_address(&w.address).map(|a| (a, w.size.min(4096)))).collect::<Result<Vec<_>, _>>()?;
        let call = qvm::MacCall {
            machine,
            load,
            entry,
            args,
            registers,
            memory,
            watch,
            timeout: Duration::from_millis(p.timeout_ms.unwrap_or(TIMEOUT_MS).clamp(1, MAX_TIMEOUT_MS)),
        };
        (call, fname, qvm::Qvm { program, home, rompath })
    };
    if !p.imports.is_empty() {
        return Err(ToolError::invalid("A classic Mac routine calls the system through its traps, which the machine answers: `imports` doesn't apply here."));
    }
    let entry = call.entry;
    ctx.report(None, format!("Booting an emulated Macintosh to run {name}…"));
    let cancel = ctx.cancel.clone();
    let stop: qvm::Cancel = std::sync::Arc::new(move || cancel.is_cancelled());
    let out = qvm::run(&q, &call, &stop).map_err(|why| {
        if why == qvm::STOPPED {
            ToolError::cancelled()
        } else {
            ToolError::unsupported(format!("The routine couldn't be run in the emulated Macintosh: {why}"))
                .with_remediation("Check qvm runs (qvm --help) and that engines.mame_roms holds MAME's macse30 ROM set.")
        }
    })?;
    let regs: serde_json::Map<String, Value> =
        out.registers.iter().filter(|(k, _)| k.len() == 2 || *k == "pc").map(|(k, v)| (k.clone(), json!(hex(u64::from(*v))))).collect();
    let result = json!({
        "function": name,
        "entry": hex(entry),
        "ran_at": hex(out.ran_at),
        "engine": format!("qvm (MAME {})", out.machine),
        "returned": out.returned,
        "stopped": out.stop,
        "return_value": out.d0,
        "return_value_hex": hex(u64::from(out.d0)),
        "return_value_signed": out.d0 as i32,
        "registers_after": regs,
        "watched": out.watched.iter().map(|(a, b)| json!({"address": hex(*a), "hex": hex::encode(b)})).collect::<Vec<_>>(),
    });
    let summary = if out.returned {
        format!("{name} returned {} ({:#x}) in D0, run in an emulated SE/30.", out.d0 as i32, out.d0)
    } else {
        format!("{name} didn't return: {}.", out.stop.clone().unwrap_or_default())
    };
    let mut e = ev(ctx, "native_function_emulate", params_json(p))?
        .result(result)
        .summary(summary)
        .confidence(if out.returned { Confidence::Observed } else { Confidence::Inferred })
        .target_content(true)
        .location(Location::address(entry))
        .limitation(Limitation::new(
            "emulated_mac",
            "Run in an emulated Macintosh SE/30 (MAME, through qvm) at its start-up screen with no disk, interrupts on: the ROM's traps and low memory are a real machine's, but no System file has loaded. Arguments go on the stack as longs (C's order) under the return address, which a6 holds too (for a ROM routine that returns with jmp (a6)) unless a6 is set; D0 is the return value; memory and watch addresses are the machine's.",
        ))
        .limitation(Limitation::new("writes", "Writes aren't listed: watch the memory it should change."));
    if call.load.is_some() {
        e = e.limitation(Limitation::new(
            "moved",
            format!(
                "Its code resource was copied to {:#x} in the machine's RAM and run there; a jump to another resource at its address in the program won't land.",
                craft_anything_engines::qvm::LOAD_AT
            ),
        ));
    }
    Ok(ToolOutput::evidence(e.build()?))
}

fn native_function_emulate(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: EmulateParams = parse_params(params)?;
    select_document(ctx, &p.document)?;
    if native(ctx)?.img.bin.arch == Arch::M68k {
        return mac_emulate(ctx, &p);
    }
    let (call, name) = {
        let st = native(ctx)?;
        let t = ctx.session.active()?;
        let f = resolve_function(t, &st.prog, &p.function)?;
        let bin = &st.img.bin;
        let cpu = cpu_of(bin.arch, bin.bits, bin.format, &bin.arch_name).ok_or_else(|| {
            ToolError::unsupported(format!("Emulating runs x86, x86-64, ARM, ARM64 and RISC-V (64-bit) code; this program is {}.", bin.arch_name))
        })?;
        // The program's memory as the loader maps it: its headers and every section.
        let mut regions: Vec<Region> = Vec::new();
        if let Some(head) = st.img.read(bin.image_base, 0x1000) {
            regions.push(Region { addr: bin.image_base, size: 0x1000, bytes: head.to_vec() });
        }
        for s in bin.sections.iter().filter(|s| s.size > 0 || s.file_size > 0) {
            let size = s.size.max(s.file_size);
            let bytes = st.img.read(s.addr, usize::try_from(s.file_size.min(size)).unwrap_or(0)).map(<[u8]>::to_vec).unwrap_or_default();
            regions.push(Region { addr: s.addr, size, bytes });
        }
        let imports = bin.import_slots.iter().filter(|s| s.kind == "slot").map(|s| (s.addr, s.name.clone())).collect();
        let args = p.args.iter().enumerate().map(|(i, v)| number(v, &format!("args[{i}]"))).collect::<Result<Vec<_>, _>>()?;
        let registers = p.registers.iter().map(|(k, v)| number(v, &format!("registers.{k}")).map(|n| (k.clone(), n))).collect::<Result<Vec<_>, _>>()?;
        let memory = p
            .memory
            .iter()
            .map(|m| {
                let at = super::parse_address(&m.address)?;
                let given = m.hex.trim().trim_start_matches("0x").replace([' ', '_'], "");
                let bytes = hex::decode(&given).map_err(|e| {
                    let why = if given.len() % 2 == 1 { format!("{} hex digits; each byte takes two (write 05, not 5)", given.len()) } else { e.to_string() };
                    ToolError::invalid(format!("memory at {}: the bytes aren't hex ({why})", m.address))
                })?;
                Ok((at, bytes))
            })
            .collect::<Result<Vec<_>, ToolError>>()?;
        let answers = p
            .imports
            .iter()
            .map(|(k, a)| {
                Ok((k.clone(), Answer { ret: a.ret.as_ref().map(|v| number(v, &format!("imports.{k}.return"))).transpose()?.unwrap_or(0), pops: a.pops }))
            })
            .collect::<Result<BTreeMap<_, _>, ToolError>>()?;
        let watch = p.watch.iter().map(|w| super::parse_address(&w.address).map(|a| (a, w.size.min(4096)))).collect::<Result<Vec<_>, _>>()?;
        let call = Call {
            cpu,
            regions,
            entry: f.entry,
            args,
            registers,
            memory,
            imports,
            answers,
            max_steps: p.max_steps.unwrap_or(STEPS).clamp(1, MAX_STEPS),
            timeout: Duration::from_millis(p.timeout_ms.unwrap_or(TIMEOUT_MS).clamp(1, MAX_TIMEOUT_MS)),
            watch,
        };
        (call, f.name.clone())
    };
    let entry = call.entry;
    let out = emulate::run(&call).map_err(|why| ToolError::unsupported(format!("The routine couldn't be set up to run: {why}")))?;
    let result = json!({
        "function": name,
        "entry": hex(entry),
        "returned": out.returned,
        "stopped": out.stop,
        "return_value": out.return_value,
        "return_value_hex": hex(out.return_value),
        "return_value_signed": out.return_value as i64,
        "return_value_i32": out.return_value as u32 as i32,
        "st0": out.st0,
        "writes": out.writes.iter().map(|(a, b)| json!({"address": hex(*a), "hex": hex::encode(b)})).collect::<Vec<_>>(),
        "watched": out.watched.iter().map(|(a, b)| json!({"address": hex(*a), "hex": hex::encode(b)})).collect::<Vec<_>>(),
        "imports_called": out.imports_called,
        "zero_pages_touched": out.demand_pages.iter().map(|a| hex(*a)).collect::<Vec<_>>(),
    });
    let summary = if out.returned {
        format!("{name} returned {} ({:#x}).", out.return_value as i64, out.return_value)
    } else {
        format!("{name} didn't return: {}.", out.stop.clone().unwrap_or_default())
    };
    let mut e = ev(ctx, "native_function_emulate", params_json(&p))?
        .result(result)
        .summary(summary)
        .confidence(if out.returned { Confidence::Observed } else { Confidence::Inferred })
        .target_content(true)
        .location(Location::address(entry))
        .limitation(Limitation::new(
            "emulated",
            "Run on an emulated CPU with the program's own memory, not the running program: the operating system, other threads and imports not answered aren't there.",
        ));
    if !out.demand_pages.is_empty() {
        e = e.limitation(Limitation::new(
            "zero_pages",
            format!(
                "it touched {} page(s) nothing in the program covers (device registers, or memory past the image); they read as zeros here, where the real machine may hold other values",
                out.demand_pages.len()
            ),
        ));
    }
    if out.writes.len() >= emulate::MAX_WRITES {
        e = e.limitation(Limitation::new("writes_truncated", format!("only the first {} writes are listed", emulate::MAX_WRITES)));
    }
    Ok(ToolOutput::evidence(e.build()?))
}

#[cfg(test)]
mod tests {
    use super::super::native_common::test_support::*;
    use craft_anything_testkit as tk;
    use serde_json::json;

    /// The System 6 builder was told "No function named or at 0x4080eea2" eight times for ROM
    /// routines that ran once the ROM was opened at its own address. An address outside the code
    /// says where the code is, and how to open a Mac ROM where it runs.
    #[test]
    fn an_address_outside_the_code_says_where_the_code_is() {
        use craft_anything_formats::{Arch, Binary};
        let at_zero = Binary::raw(Arch::M68k, 0, 0x40000, 0);
        let e = super::not_in_code(0x4080_eea2, &at_zero, std::path::Path::new("D:/p/rom.bin"));
        assert!(e.message.contains("0x4080eea2 isn't in this program's code") && e.message.contains("0x0..0x40000"), "{}", e.message);
        let how = e.remediation.unwrap();
        assert!(how.contains("entry_point 0x40800000") && how.contains("os mac") && how.contains("D:/p/rom.bin"), "{how}");
        assert_eq!(e.details.unwrap()["reason"], "address_not_in_code");
        // Not a Mac ROM address: just where the code is, and how to name a function instead.
        let e = super::not_in_code(0x9000_0000, &at_zero, std::path::Path::new("x"));
        assert!(e.remediation.unwrap().contains("native_functions_search"));
    }

    /// The xv6 builder passed growproc "-4096" and got "must be a whole number or 0x-hex".
    #[test]
    fn negative_and_float_written_numbers_are_read_as_the_register_holds_them() {
        use super::number;
        assert_eq!(number(&json!("-4096"), "args[0]").unwrap(), 0u64.wrapping_sub(4096));
        assert_eq!(number(&json!("-0x10"), "args[0]").unwrap(), 0u64.wrapping_sub(16));
        assert_eq!(number(&json!(-1), "args[0]").unwrap(), u64::MAX);
        assert_eq!(number(&json!(4096.0), "args[0]").unwrap(), 4096);
        assert!(number(&json!(2.5), "args[0]").is_err());
        assert!(number(&json!("-x"), "args[0]").unwrap_err().message.contains("negative ones too"));
    }

    /// 68k code goes to qvm, not to the CPU emulator: without qvm set it says how to set it up, and
    /// what can't be run on a Mac (another CPU's registers, `imports`) is refused before anything
    /// starts. Running it is checked live (an SE/30 in MAME), not here.
    #[test]
    fn a_mac_routine_needs_qvm_and_is_checked_before_it_runs() {
        let fork = tk::mac::mac_application();
        let e = engine_with("app", &fork);
        e.session().settings.deep_mode = true;
        let err = call_err(&e, "native_function_emulate", json!({"function": "jt_0"}));
        assert!(err.message.contains("needs qvm") && err.remediation.unwrap_or_default().contains("mame_roms"), "{}", err.message);
        // Raw 68k code (as the System 6 builder opened the ROM) goes to qvm too, not refused as raw.
        let raw = crate::Engine::new(crate::testing::session());
        raw.session().settings.deep_mode = true;
        let blob = craft_anything_testkit::temp_file("add.bin", &[0x20, 0x2f, 0, 4, 0xd0, 0xaf, 0, 8, 0x4e, 0x75]);
        raw.call(
            "core_target_open",
            json!({"path": blob.to_string_lossy(), "format": "raw-binary", "architecture": "m68k", "entry_point": "0x1000"}),
            crate::CallOptions::new(crate::Caller::Cli),
        )
        .unwrap();
        let err = call_err(&raw, "native_function_emulate", json!({"function": "0x1000"}));
        assert!(err.message.contains("needs qvm"), "{}", err.message);
        // With qvm set (a file that isn't a program, so nothing starts), it gets as far as qvm.
        let d = tempfile::tempdir().unwrap();
        let stand_in = d.path().join("qvm.exe");
        std::fs::write(&stand_in, b"not run").unwrap();
        raw.session().settings.engines.tools.qvm = Some(stand_in);
        let err = call_err(&raw, "native_function_emulate", json!({"function": "0x1000"}));
        assert!(!err.message.contains("raw machine code") && err.message.contains("emulated Macintosh"), "{}", err.message);
        let d = tempfile::tempdir().unwrap();
        let stand_in = d.path().join("qvm.exe");
        std::fs::write(&stand_in, b"not run").unwrap();
        e.session().settings.engines.tools.qvm = Some(stand_in);
        let err = call_err(&e, "native_function_emulate", json!({"function": "jt_0", "registers": {"rax": 1}}));
        assert!(err.message.contains("isn't a 68k register"), "{}", err.message);
        let err = call_err(&e, "native_function_emulate", json!({"function": "jt_0", "imports": {"x": {"return": 1}}}));
        assert!(err.message.contains("traps"), "{}", err.message);
    }

    /// The fixture's `helper(n)` sums 1..n: emulated, it gives what the code computes.
    #[test]
    fn a_function_of_the_program_runs_from_its_arguments() {
        let (elf, _) = tk::elf64(tk::ElfArch::X86_64, true);
        let e = engine_with("prog", &elf);
        e.session().settings.deep_mode = true;
        let r = call(&e, "native_function_emulate", json!({"function": "helper", "args": [5]}));
        assert_eq!(r["result"]["returned"], true, "{r}");
        assert_eq!(r["result"]["return_value"], 15, "1+2+3+4+5: {r}");
        assert_eq!(r["confidence"], "observed");
        let r = call(&e, "native_function_emulate", json!({"function": "helper", "args": ["0x3"]}));
        assert_eq!(r["result"]["return_value"], 6);
        // main calls puts through its import slot: unanswered, it stops there and says so.
        let r = call(&e, "native_function_emulate", json!({"function": "main"}));
        assert_eq!(r["result"]["returned"], false);
        assert!(r["result"]["stopped"].as_str().unwrap().contains("puts"), "{r}");
        assert!(call_err(&e, "native_function_emulate", json!({"function": "helper", "args": [[1]]})).message.contains("args[0]"));
    }
}

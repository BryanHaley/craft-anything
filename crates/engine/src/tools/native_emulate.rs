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
        "Run one function of the program on an emulated CPU, without running the program: its memory is loaded as the loader would, the function is called with `args` in its CPU's calling convention, and it runs until it returns (or max_steps / timeout_ms). Calls to imports stop it, unless `imports` says what each returns ({\"__vbaFpI2\": {\"return\": 5, \"pops\": 0}}). Returns the return value, the x87 st0 for a float, the memory it wrote and any `watch` memory. Set `registers` and `memory` first when the routine reads globals or registers. For high accuracy mode's routine cases (how: emulated). x86, x86-64, ARM and ARM64.",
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
    pub function: String,
    /// Its arguments, in order: numbers (negative ones as two's complement) or 0x-hex.
    #[serde(default)]
    pub args: Vec<Value>,
    /// Registers to set first, by name (`ecx` for a `this` pointer, `x9`…).
    #[serde(default)]
    pub registers: BTreeMap<String, Value>,
    /// Memory to set first: address (0x-hex) and bytes as hex.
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
    let bad = || ToolError::invalid(format!("{what} must be a whole number or 0x-hex, not {v}"));
    match v {
        Value::Number(n) => n.as_u64().or_else(|| n.as_i64().map(|i| i as u64)).ok_or_else(bad),
        Value::String(s) => super::parse_address(s).map_err(|_| bad()),
        Value::Bool(b) => Ok(u64::from(*b)),
        _ => Err(bad()),
    }
}

fn cpu_of(arch: Arch, bits: u8, format: Format) -> Option<Cpu> {
    Some(match (arch, bits) {
        (Arch::X86, _) => Cpu::X86,
        (Arch::X86_64, _) if matches!(format, Format::Pe) => Cpu::X64Windows,
        (Arch::X86_64, _) => Cpu::X64SysV,
        (Arch::Arm, _) => Cpu::Arm,
        (Arch::Aarch64, _) => Cpu::Arm64,
        _ => return None,
    })
}

fn native_function_emulate(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: EmulateParams = parse_params(params)?;
    select_document(ctx, &p.document)?;
    let (call, name) = {
        let st = native(ctx)?;
        let t = ctx.session.active()?;
        let f = resolve_function(t, &st.prog, &p.function)?;
        let bin = &st.img.bin;
        let cpu = cpu_of(bin.arch, bin.bits, bin.format)
            .ok_or_else(|| ToolError::unsupported(format!("Emulating runs x86, x86-64, ARM and ARM64 code; this program is {}.", bin.arch_name)))?;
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
                let bytes = hex::decode(m.hex.trim()).map_err(|e| ToolError::invalid(format!("memory at {}: {e}", m.address)))?;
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

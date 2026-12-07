//! Register def-use inside one function: which instruction's result each instruction reads,
//! where the incoming parameters are used, and the function's side effects (stores, calls).
//! Reaching definitions over the CFG, register-level, bounded.

use crate::decode::{ArmConsts, Flow, Insn, Kind, Mode, Op};
use crate::image::Image;
use crate::program::{Function, Program};
use craft_anything_formats::{Format, hex_addr};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DfNode {
    pub id: usize,
    /// `instruction` or `parameter`
    pub kind: &'static str,
    #[serde(with = "hex_addr::opt")]
    pub addr: Option<u64>,
    pub text: String,
    pub defines: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DfEdge {
    pub from: usize,
    pub to: usize,
    pub register: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Effect {
    #[serde(with = "hex_addr")]
    pub addr: u64,
    /// store, call
    pub kind: &'static str,
    pub text: String,
    /// Registers whose values flow into the effect.
    pub inputs: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DefUse {
    pub nodes: Vec<DfNode>,
    pub edges: Vec<DfEdge>,
    pub parameters: Vec<String>,
    /// (parameter, instruction address) where an incoming argument is read.
    pub parameter_uses: Vec<(String, String)>,
    pub effects: Vec<Effect>,
    pub truncated: bool,
}

/// True when `r` is stack-pointer, frame-pointer, program-counter, or flag bookkeeping for `mode`
/// rather than a tracked data register (`r13`/`r15` are SP/PC only on 32-bit ARM and Thumb).
fn ignored(mode: Mode, r: &str) -> bool {
    matches!(r, "rsp" | "esp" | "sp" | "rip" | "rflags" | "eflags" | "flags" | "x30" | "x29" | "rbp")
        || (matches!(mode, Mode::A32 | Mode::T32) && matches!(r, "r13" | "r15"))
        || (mode.is_ppc() && r == "r1")
}

/// RISC-V's argument registers, in order (the standard calling convention).
pub const RV_ARGS: [&str; 8] = ["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"];
/// What a RISC-V call may change: the return address, temporaries and arguments.
pub const RV_CLOBBERED: [&str; 16] = ["ra", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"];

/// Build the def-use graph of `f`.
pub fn def_use(img: &Image, prog: &Program, f: &Function, max_nodes: usize, max_edges: usize) -> DefUse {
    let mode = prog.mode;
    let args: &[&str] = match mode {
        Mode::X64 if img.bin.format == Format::Pe => &["rcx", "rdx", "r8", "r9"],
        Mode::X64 => &["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
        Mode::A64 => &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
        Mode::A32 | Mode::T32 => &["r0", "r1", "r2", "r3"],
        Mode::Rv32 | Mode::Rv64 => &RV_ARGS,
        Mode::Mips32 | Mode::Mips32El => &crate::mips::O32_ARGS,
        Mode::Mips64 | Mode::Mips64El => &crate::mips::N64_ARGS,
        m if m.is_ppc() => &crate::ppc::ARGS,
        _ => &[],
    };
    let clobbered: &[&str] = match mode {
        Mode::X64 if img.bin.format == Format::Pe => &["rax", "rcx", "rdx", "r8", "r9", "r10", "r11"],
        Mode::X64 => &["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"],
        Mode::A64 => &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17"],
        Mode::A32 | Mode::T32 => &["r0", "r1", "r2", "r3", "r12"],
        Mode::Rv32 | Mode::Rv64 => &RV_CLOBBERED,
        Mode::Mips32 | Mode::Mips32El => &crate::mips::O32_CLOBBERED,
        Mode::Mips64 | Mode::Mips64El => &crate::mips::N64_CLOBBERED,
        m if m.is_ppc() => &crate::ppc::CLOBBERED,
        // 68k code passes arguments on the stack; d0-d2, a0 and a1 are scratch.
        Mode::M68k => &["d0", "d1", "d2", "a0", "a1"],
        _ => &["rax", "rcx", "rdx"],
    };
    let ret = match mode {
        Mode::A64 => "x0",
        Mode::A32 | Mode::T32 => "r0",
        Mode::M68k => "d0",
        Mode::Rv32 | Mode::Rv64 => "a0",
        m if m.is_mips() => "v0",
        m if m.is_ppc() => "r3",
        _ => "rax",
    };
    let mut out = DefUse::default();
    // Parameters and instructions share one node budget. Charge before decoding so a
    // small requested graph does not first allocate every instruction in the function.
    let mut param_node: BTreeMap<String, usize> = BTreeMap::new();
    for r in args.iter().take(max_nodes) {
        let id = out.nodes.len();
        param_node.insert((*r).to_string(), id);
        out.nodes.push(DfNode { id, kind: "parameter", addr: None, text: format!("incoming {r}"), defines: vec![(*r).to_string()] });
    }
    out.truncated = param_node.len() < args.len();
    let mut remaining = max_nodes.saturating_sub(out.nodes.len());
    let mut blocks: Vec<Vec<Insn>> = Vec::new();
    let mut complete_blocks = Vec::new();
    let gp = mode.is_mips().then(|| crate::mips::global_pointer(&img.bin)).flatten();
    for b in &f.blocks {
        if remaining == 0 {
            out.truncated = true;
            break;
        }
        let mut v = Vec::new();
        let mut consts = ArmConsts::for_mode(mode);
        if let Some(gp) = gp {
            consts.set("gp", gp);
        }
        let mut a = b.start;
        while a < b.end && v.len() < 20_000 && remaining > 0 {
            let Some(mut i) = img.decode(a, true) else { break };
            let next = i.end();
            if next <= a {
                break;
            }
            if mode.builds_addresses() {
                consts.apply(&mut i);
            }
            // Calls define the return register and clobber the scratch registers.
            if matches!(i.flow, Flow::Call { .. } | Flow::IndirectCall { .. }) {
                for c in clobbered {
                    if !i.writes.iter().any(|w| w == c) {
                        i.writes.push((*c).to_string());
                    }
                }
                for r in args {
                    if !i.reads.iter().any(|x| x == r) {
                        i.reads.push((*r).to_string());
                    }
                }
            }
            if matches!(i.flow, Flow::Return) && !i.reads.iter().any(|x| x == ret) {
                i.reads.push(ret.to_string());
            }
            a = next;
            remaining -= 1;
            v.push(i);
        }
        // A MIPS delay slot runs before its branch: its definitions reach the branch's uses.
        if mode.delay_slots() {
            crate::mips::slots_first(&mut v, |at| img.read(at, 4).and_then(|w| crate::mips::delay_slot(mode.big_endian(), w)));
        }
        let complete = a >= b.end;
        out.truncated |= !complete;
        complete_blocks.push(complete);
        blocks.push(v);
    }
    // Nodes: parameters, then the instructions already charged above.
    let mut node_of: BTreeMap<u64, usize> = BTreeMap::new();
    for v in &blocks {
        for i in v {
            let id = out.nodes.len();
            node_of.insert(i.addr, id);
            out.nodes.push(DfNode {
                id,
                kind: "instruction",
                addr: Some(i.addr),
                text: i.text(),
                defines: i.writes.iter().filter(|w| !ignored(mode, w)).cloned().collect(),
            });
        }
    }
    // Reaching definitions: reg → set of defining node ids.
    type Defs = BTreeMap<String, BTreeSet<usize>>;
    let n = blocks.len();
    let index: BTreeMap<u64, usize> = f.blocks.iter().take(n).enumerate().map(|(i, b)| (b.start, i)).collect();
    let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (i, b) in f.blocks.iter().take(n).enumerate() {
        if complete_blocks.get(i) != Some(&true) {
            // An omitted tail may overwrite registers before reaching a successor.
            // Do not present definitions from the retained prefix as its output.
            continue;
        }
        for s in &b.succs {
            if let Some(&j) = index.get(s)
                && let Some(p) = preds.get_mut(j)
            {
                p.push(i);
            }
        }
    }
    let entry = index.get(&f.entry).copied();
    let mut entry_defs: Defs = BTreeMap::new();
    for (r, id) in &param_node {
        entry_defs.insert(r.clone(), BTreeSet::from([*id]));
    }
    let noreturn_calls: BTreeSet<u64> =
        f.calls.iter().filter(|call| node_of.contains_key(&call.site) && prog.call_is_noreturn(call)).map(|call| call.site).collect();
    let record_writes = |cur: &mut Defs, i: &Insn, id: usize| {
        let conditional_call = i.cond.is_some() && matches!(i.flow, Flow::Call { .. } | Flow::IndirectCall { .. });
        if conditional_call && noreturn_calls.contains(&i.addr) {
            // Only the skipped path continues; a non-returning call supplies no later value.
            return;
        }
        for w in &i.writes {
            if !ignored(mode, w) {
                let definitions = cur.entry(w.clone()).or_default();
                // A skipped call keeps the earlier value; an unconditional write replaces it.
                if !conditional_call {
                    definitions.clear();
                }
                definitions.insert(id);
            }
        }
    };
    let transfer = |inp: &Defs, insns: &[Insn]| -> Defs {
        let mut cur = inp.clone();
        for i in insns {
            if let Some(&id) = node_of.get(&i.addr) {
                record_writes(&mut cur, i, id);
            }
        }
        cur
    };
    let mut outs: Vec<Defs> = vec![BTreeMap::new(); n];
    let mut ins: Vec<Defs> = vec![BTreeMap::new(); n];
    let mut changed = true;
    let mut rounds = 0;
    while changed && rounds < 64 {
        changed = false;
        rounds += 1;
        for b in 0..n {
            let mut inp: Defs = if Some(b) == entry { entry_defs.clone() } else { BTreeMap::new() };
            for &p in preds.get(b).map(Vec::as_slice).unwrap_or(&[]) {
                if let Some(po) = outs.get(p) {
                    for (r, ds) in po {
                        inp.entry(r.clone()).or_default().extend(ds.iter().copied());
                    }
                }
            }
            let o = transfer(&inp, blocks.get(b).map(Vec::as_slice).unwrap_or(&[]));
            if outs.get(b) != Some(&o) {
                if let Some(x) = outs.get_mut(b) {
                    *x = o;
                }
                changed = true;
            }
            if let Some(x) = ins.get_mut(b) {
                *x = inp;
            }
        }
    }
    if rounds >= 64 {
        out.truncated = true;
    }
    // Edges and effects.
    let mut params_used: BTreeSet<String> = BTreeSet::new();
    for (b, v) in blocks.iter().enumerate() {
        let mut cur = ins.get(b).cloned().unwrap_or_default();
        for i in v {
            let Some(&me) = node_of.get(&i.addr) else { continue };
            for r in &i.reads {
                if ignored(mode, r) {
                    continue;
                }
                for &d in cur.get(r).map(|s| s.iter().copied().collect::<Vec<_>>()).unwrap_or_default().iter() {
                    if out.edges.len() >= max_edges {
                        out.truncated = true;
                        break;
                    }
                    out.edges.push(DfEdge { from: d, to: me, register: r.clone() });
                    if param_node.get(r) == Some(&d) {
                        params_used.insert(r.clone());
                        if out.parameter_uses.len() < 4096 {
                            out.parameter_uses.push((r.clone(), format!("{:#x}", i.addr)));
                        }
                    }
                }
            }
            let is_store = i.writes_memory();
            if is_store && out.effects.len() < 4096 {
                out.effects.push(Effect {
                    addr: i.addr,
                    kind: "store",
                    text: i.text(),
                    inputs: i.reads.iter().filter(|r| !ignored(mode, r)).cloned().collect(),
                });
            }
            if matches!(i.flow, Flow::Call { .. } | Flow::IndirectCall { .. }) && out.effects.len() < 4096 {
                let name = match i.flow {
                    Flow::Call { target } => prog.name_at(target).unwrap_or_else(|| format!("sub_{target:x}")),
                    Flow::IndirectCall { slot: Some(s) } => prog.import_slots.get(&s).map(|x| x.name.clone()).unwrap_or_else(|| i.text()),
                    _ => i.text(),
                };
                let inputs = args
                    .iter()
                    .filter(|r| cur.get(**r).is_some_and(|s| s.iter().any(|d| !param_node.values().any(|p| p == d))))
                    .map(|r| (*r).to_string())
                    .collect();
                out.effects.push(Effect { addr: i.addr, kind: "call", text: name, inputs });
            }
            record_writes(&mut cur, i, me);
        }
    }
    out.parameters = args.iter().filter(|a| params_used.contains(**a)).map(|a| (*a).to_string()).collect();
    out
}

impl Insn {
    /// True when an x86 instruction writes its memory operand (`mov [m], r`, `add [m], r`…).
    fn mode_writes_memory(&self) -> bool {
        matches!(self.ops.first(), Some(Op::Mem(_)))
            && matches!(self.kind, Kind::Mov | Kind::Add | Kind::Sub | Kind::And | Kind::Or | Kind::Xor | Kind::Inc | Kind::Dec)
    }

    /// True when it writes memory: a store (`str`, `stp`, `sw`…), or an x86 instruction whose
    /// destination is a memory operand. A data reference it makes is then a write, not a read.
    pub fn writes_memory(&self) -> bool {
        matches!(self.kind, Kind::Store | Kind::StorePair) || self.mode_writes_memory()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::NoControl;
    use crate::program::Limits;
    use craft_anything_testkit as tk;
    use std::sync::Arc;

    /// Who writes a global, told from who reads it: `mov [0x2000], eax` writes, `mov eax, [0x2000]`
    /// and `cmp [0x2000], eax` read.
    #[test]
    fn a_store_to_a_global_is_a_write_and_a_load_is_a_read() {
        let bytes = vec![
            0x89, 0x04, 0x25, 0x00, 0x20, 0x00, 0x00, // mov [0x2000], eax
            0x8b, 0x04, 0x25, 0x00, 0x20, 0x00, 0x00, // mov eax, [0x2000]
            0x39, 0x04, 0x25, 0x00, 0x20, 0x00, 0x00, // cmp [0x2000], eax
            0xc3,
        ];
        let bin = craft_anything_formats::Binary::raw(craft_anything_formats::Arch::X86_64, 0x1000, bytes.len() as u64, 0);
        let img = Image::from_binary(Arc::from(bytes), bin);
        let at = |va: u64| img.decode(va, false).unwrap();
        assert!(at(0x1000).writes_memory(), "{}", at(0x1000).text());
        assert!(!at(0x1007).writes_memory(), "{}", at(0x1007).text());
        assert!(!at(0x100e).writes_memory(), "a compare only reads: {}", at(0x100e).text());
        assert!(at(0x1000).refs.contains(&0x2000) && at(0x1007).refs.contains(&0x2000));
    }

    fn raw_flow(bytes: Vec<u8>, arch: craft_anything_formats::Arch, thumb: bool) -> DefUse {
        let mut bin = craft_anything_formats::Binary::raw(arch, 0x1000, bytes.len() as u64, 0);
        if thumb {
            bin.entry = Some(0x1001);
        }
        let img = Image::from_binary(Arc::from(bytes), bin);
        let p = Program::analyze(&img, &Limits::default(), &NoControl).unwrap();
        let f = p.functions.get(&0x1000).unwrap();
        assert!(f.returns && !f.truncated);
        let flow = def_use(&img, &p, f, 5000, 10000);
        assert!(!flow.truncated);
        flow
    }

    #[test]
    fn arm32_calls_define_arm_scratch_registers_and_return_r0() {
        // Save the link register, call through r3, then restore the caller's return address.
        let a32 = [0xe92d4010u32, 0xe12fff33, 0xe8bd8010].into_iter().flat_map(u32::to_le_bytes).collect();
        let thumb = vec![0x10, 0xb5, 0x98, 0x47, 0x10, 0xbd];
        for (bytes, is_thumb, call_addr, ret_addr) in [(a32, false, 0x1004, 0x1008), (thumb, true, 0x1002, 0x1004)] {
            let flow = raw_flow(bytes, craft_anything_formats::Arch::Arm, is_thumb);
            let call = flow.nodes.iter().find(|n| n.addr == Some(call_addr)).unwrap();
            let ret = flow.nodes.iter().find(|n| n.addr == Some(ret_addr)).unwrap();
            for register in ["r0", "r1", "r2", "r3", "r12"] {
                assert!(call.defines.iter().any(|r| r == register), "{flow:?}");
            }
            assert!(!call.defines.iter().any(|r| matches!(r.as_str(), "rax" | "rcx" | "rdx" | "eax" | "ecx" | "edx")), "{flow:?}");
            assert!(flow.edges.iter().any(|e| e.from == call.id && e.to == ret.id && e.register == "r0"), "{flow:?}");
        }
    }

    #[test]
    fn arm32_leaf_results_reach_the_return() {
        let a32 = [0xe3a00007u32, 0xe12fff1e].into_iter().flat_map(u32::to_le_bytes).collect();
        let thumb = vec![0x07, 0x20, 0x70, 0x47];
        for (bytes, is_thumb, ret_addr) in [(a32, false, 0x1004), (thumb, true, 0x1002)] {
            let flow = raw_flow(bytes, craft_anything_formats::Arch::Arm, is_thumb);
            let value = flow.nodes.iter().find(|n| n.addr == Some(0x1000)).unwrap();
            let ret = flow.nodes.iter().find(|n| n.addr == Some(ret_addr)).unwrap();
            assert!(flow.edges.iter().any(|e| e.from == value.id && e.to == ret.id && e.register == "r0"), "{flow:?}");
        }
    }

    #[test]
    fn other_architectures_keep_their_word_result_registers() {
        let a64 = [0xd28000e0u32, 0xd65f03c0].into_iter().flat_map(u32::to_le_bytes).collect();
        let x64 = vec![0xb8, 7, 0, 0, 0, 0xc3];
        // addi a0, zero, 7 ; jalr zero, 0(ra)
        let rv = [0x0070_0513u32, 0x0000_8067].into_iter().flat_map(u32::to_le_bytes).collect();
        for (bytes, arch, ret_addr, register) in [
            (a64, craft_anything_formats::Arch::Aarch64, 0x1004, "x0"),
            (x64, craft_anything_formats::Arch::X86_64, 0x1005, "rax"),
            (rv, craft_anything_formats::Arch::RiscV64, 0x1004, "a0"),
        ] {
            let flow = raw_flow(bytes, arch, false);
            let value = flow.nodes.iter().find(|n| n.addr == Some(0x1000)).unwrap();
            let ret = flow.nodes.iter().find(|n| n.addr == Some(ret_addr)).unwrap();
            assert!(flow.edges.iter().any(|e| e.from == value.id && e.to == ret.id && e.register == register), "{flow:?}");
        }
    }

    /// RISC-V's arguments are a0..a7: a function that adds its first two reads them as parameters,
    /// and the sum reaches the return in a0.
    #[test]
    fn riscv_arguments_are_parameters_and_the_result_returns_in_a0() {
        // add a0, a0, a1 ; jalr zero, 0(ra)
        let rv = [0x00b5_0533u32, 0x0000_8067].into_iter().flat_map(u32::to_le_bytes).collect();
        let flow = raw_flow(rv, craft_anything_formats::Arch::RiscV64, false);
        assert_eq!(flow.parameters, ["a0", "a1"], "{flow:?}");
        let add = flow.nodes.iter().find(|n| n.addr == Some(0x1000)).unwrap();
        let ret = flow.nodes.iter().find(|n| n.addr == Some(0x1004)).unwrap();
        assert!(flow.edges.iter().any(|e| e.from == add.id && e.to == ret.id && e.register == "a0"), "{flow:?}");
    }

    /// PowerPC's arguments are r3..r10 and the result returns in r3; the stack pointer r1 is
    /// bookkeeping, not a parameter.
    #[test]
    fn powerpc_arguments_are_parameters_and_the_result_returns_in_r3() {
        // stwu r1, -16(r1) ; add r3, r3, r4 ; addi r1, r1, 16 ; blr
        let ppc = [0x9421_fff0u32, 0x7c63_2214, 0x3821_0010, 0x4e80_0020].into_iter().flat_map(u32::to_be_bytes).collect();
        let flow = raw_flow(ppc, craft_anything_formats::Arch::PowerPc, false);
        assert_eq!(flow.parameters, ["r3", "r4"], "{flow:?}");
        let add = flow.nodes.iter().find(|n| n.addr == Some(0x1004)).unwrap();
        let ret = flow.nodes.iter().find(|n| n.addr == Some(0x100c)).unwrap();
        assert!(flow.edges.iter().any(|e| e.from == add.id && e.to == ret.id && e.register == "r3"), "{flow:?}");
    }

    #[test]
    fn helper_def_use() {
        let (elf, _) = tk::elf64(tk::ElfArch::X86_64, true);
        let img = Image::parse(Arc::from(elf)).unwrap();
        let p = Program::analyze(&img, &Limits::default(), &NoControl).unwrap();
        let h = p.function_by_name("helper").unwrap();
        let du = def_use(&img, &p, h, 5000, 10000);
        assert_eq!(du.parameters, vec!["rdi".to_string()]);
        // `add eax, edi` reads rdi from the parameter and from the loop's `sub edi, 1`.
        let add = du.nodes.iter().find(|n| n.text.starts_with("add eax")).unwrap();
        let froms: Vec<_> = du.edges.iter().filter(|e| e.to == add.id && e.register == "rdi").map(|e| e.from).collect();
        assert_eq!(froms.len(), 2, "{du:?}");
        let main = p.function_by_name("main").unwrap();
        let du = def_use(&img, &p, main, 5000, 10000);
        assert!(du.effects.iter().any(|e| e.kind == "call" && e.text == "puts"));
        assert!(du.effects.iter().any(|e| e.kind == "store"));
        let tiny = def_use(&img, &p, main, 3, 2);
        assert!(tiny.truncated);
    }
}

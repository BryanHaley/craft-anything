//! Signs that no compiler made a function: that a person wrote it in assembly, or that a tool
//! changed it so that it's hard to read. Each is said with where it was seen.

use crate::flow::Code;
use crate::front::Built;
use crate::image::Image;
use crate::pcode::{IntOp, OpCode, Space, evaluate};
use crate::ssa::{End, Id, Kind, Ssa};
use iced_x86::{Decoder, DecoderOptions, Mnemonic, Register};
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[derive(Debug, Clone, Default)]
pub struct Signs {
    /// That it was written by hand.
    pub hand: Vec<String>,
    /// That it was changed to be hard to read.
    pub shield: Vec<String>,
    /// That it looks at what runs it: a debugger, a virtual machine, the time taken.
    pub watch: Vec<String>,
}

/// Bytes nothing runs, between what does: more than a few, and not what fills room up.
fn unused(code: &Code, image: &Image, big: bool) -> Option<u32> {
    let mut end = None;
    for (a, n) in &code.instructions {
        if let Some(e) = end.filter(|e| a > e) {
            let gap = image.read(e, (a - e) as usize)?;
            let fills = gap.iter().all(|b| matches!(b, 0 | 0x90 | 0xcc)) || nops(gap);
            if !fills && !big {
                return Some(e);
            }
        }
        end = Some(end.unwrap_or(0).max(a + n));
    }
    None
}

/// Whether x86 code is only instructions that do nothing.
fn nops(b: &[u8]) -> bool {
    let mut d = Decoder::new(32, b, DecoderOptions::NONE);
    let mut any = false;
    while d.can_decode() {
        let i = d.decode();
        let same = i.mnemonic() == Mnemonic::Lea && i.memory_base() == i.op0_register() && i.memory_displacement32() == 0 && i.memory_index() == Register::None;
        if !(i.mnemonic() == Mnemonic::Nop || same || i.mnemonic() == Mnemonic::Mov && i.op0_register() == i.op1_register()) {
            return false;
        }
        any = true;
    }
    any
}

/// A value with the numbers below it made up: the same made-up number for the same place.
fn with(s: &Ssa, id: Id, made_up: &mut HashMap<Id, u64>, seed: &mut u64, depth: u32) -> Option<u64> {
    let id = s.resolve(id);
    let n = s.node(id);
    match &n.kind {
        Kind::Const(c) => Some(*c),
        Kind::Op(op) if depth < 12 => {
            let ins: Vec<u64> = n.ins.iter().map(|i| with(s, *i, made_up, seed, depth + 1)).collect::<Option<_>>()?;
            let sizes: Vec<u32> = n.ins.iter().map(|i| s.node(*i).size).collect();
            evaluate(*op, &ins, &sizes, n.size)
        }
        _ => Some(*made_up.entry(id).or_insert_with(|| {
            *seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            let bits = 8 * n.size.min(8);
            (*seed >> 13) & (u64::MAX >> (64 - bits))
        })),
    }
}

/// Something compared that comes out the same whatever it's worked out from.
fn settled(s: &Ssa, cond: Id) -> bool {
    let n = s.node(cond);
    let compares = matches!(n.kind, Kind::Op(OpCode::Int(IntOp::Equal | IntOp::NotEqual | IntOp::LessThan(_) | IntOp::LessThanOrEqual(_))));
    if !compares {
        return matches!(n.kind, Kind::Const(_)) || n.ins.first().is_some_and(|i| matches!(n.kind, Kind::Op(OpCode::Bool(_))) && settled(s, *i));
    }
    n.ins.iter().any(|x| {
        if s.constant(*x).is_some() {
            return false;
        }
        let mut seed = 99;
        let mut seen = BTreeSet::new();
        let mut leaves = 0;
        for _ in 0..24 {
            let mut made_up = HashMap::new();
            match with(s, *x, &mut made_up, &mut seed, 0) {
                Some(v) => seen.insert(v),
                None => return false,
            };
            leaves = made_up.len();
        }
        seen.len() == 1 && leaves > 0
    })
}

/// A block that nearly all the others go back to, and that goes on by a number each of them set.
fn dispatches(s: &Ssa) -> bool {
    if s.blocks.len() < 7 {
        return false;
    }
    s.blocks.iter().enumerate().any(|(b, x)| {
        let numbers = |phi: &Id| {
            let ins = &s.node(*phi).ins;
            let sets: BTreeSet<u64> = ins.iter().filter_map(|i| s.constant(*i)).collect();
            sets.len() >= 4 && ins.iter().filter(|i| s.constant(**i).is_some()).count() * 10 >= ins.len() * 6
        };
        // What it holds is looked at at once.
        let looked = |phi: &Id| {
            let near: Vec<&End> = std::iter::once(&x.end).chain(x.succs.iter().map(|t| &s.blocks[*t].end)).collect();
            near.iter().any(|e| match e {
                End::If { cond, .. } => s.node(*cond).ins.iter().any(|i| below(s, *i, *phi, 0)),
                End::Switch { value, .. } => below(s, *value, *phi, 0),
                _ => false,
            })
        };
        x.preds.iter().filter(|p| **p >= b).count() >= 4 && x.phis.iter().any(|p| s.resolve(*p) == *p && numbers(p) && looked(p))
    })
}

fn below(s: &Ssa, id: Id, what: Id, depth: u32) -> bool {
    let id = s.resolve(id);
    id == what || depth < 5 && matches!(s.node(id).kind, Kind::Op(_)) && s.node(id).ins.iter().any(|i| below(s, *i, what, depth + 1))
}

/// Everything one function's code says of itself.
pub fn of(code: &Code, built: Option<&Built>, image: &Image, processor: &str) -> Signs {
    let mut out = Signs::default();
    let x86 = processor.starts_with('x');
    let mut last = 0;
    for (a, n) in &code.instructions {
        if *a < last {
            out.shield.push(format!("instructions that overlap at {a:x}"));
            break;
        }
        last = a + n;
    }
    if let Some(a) = unused(code, image, !x86) {
        out.shield.push(format!("bytes at {a:x} that nothing runs"));
    }
    for o in code.ops.iter().filter(|o| o.code == OpCode::Call) {
        let Some(to) = o.ins.first().filter(|v| v.space != Space::Const).map(|v| v.offset as u32) else { continue };
        let next = code.instructions.get(&(o.addr as u32)).map_or(0, |n| o.addr as u32 + n);
        let inside = code.instructions.range(..=to).next_back().is_some_and(|(a, n)| to < a + n + 0x40) && to > next;
        if inside && to - next < 0x100 && code.instructions.keys().next().is_some_and(|e| to > *e) && code.instructions.contains_key(&to) {
            out.shield.push(format!("a call at {:x} over data after it", o.addr));
        }
    }
    if x86 {
        by_x86(code, image, processor == "x64", &mut out);
    }
    let Some(b) = built else { return out };
    for x in &b.ssa.blocks {
        if let End::If { cond, .. } = x.end
            && settled(&b.ssa, cond)
        {
            out.shield.push(format!("a condition near {:x} that always comes out the same", x.start));
            break;
        }
    }
    if dispatches(&b.ssa) {
        out.shield.push("a dispatcher that every part goes back to".into());
    }
    for (a, v) in &b.odd_ends {
        out.hand.push(format!("{v} at {a:x}"));
    }
    if !b.undone.is_empty() {
        let list: Vec<String> = b.undone.iter().map(|a| format!("{a:x}")).collect();
        out.shield.push(format!("jumps hidden as something else at {}, read as the jumps they are", list.join(", ")));
    }
    let live = b.ssa.live();
    for (_, n) in b.ssa.nodes.iter().enumerate().filter(|(k, _)| live[*k]) {
        if let (Kind::Store, Some(a)) = (&n.kind, n.ins.first().and_then(|i| b.ssa.constant(*i)))
            && image.is_code(a as u32)
        {
            out.shield.push(format!("it writes to code at {a:x}"));
            break;
        }
    }
    if let Some(why) = &b.odd {
        out.hand.push(why.clone());
    }
    out
}

fn by_x86(code: &Code, image: &Image, long: bool, out: &mut Signs) {
    let mut seen: BTreeMap<&'static str, u32> = BTreeMap::new();
    for a in code.instructions.keys() {
        let Some(b) = image.from(*a) else { continue };
        let i = Decoder::with_ip(if long { 64 } else { 32 }, b.get(..16).unwrap_or(b), u64::from(*a), DecoderOptions::NONE).decode();
        if crate::facts::by_hand(i.mnemonic())
            && !(0..i.op_count()).any(|k| i.op_register(k).is_xmm())
            && !matches!(i.mnemonic(), Mnemonic::Rdtsc | Mnemonic::Cpuid)
        {
            seen.entry("instructions compilers don't make").or_insert(*a);
        }
        match i.mnemonic() {
            Mnemonic::Rdtsc | Mnemonic::Rdtscp => out.watch.push(format!("the processor's clock at {a:x}")),
            Mnemonic::Cpuid => out.watch.push(format!("which processor it is at {a:x}")),
            _ => {}
        }
        let environment = if long { (Register::GS, 0x60) } else { (Register::FS, 0x30) };
        if i.segment_prefix() == environment.0 && i.memory_base() == Register::None && i.memory_displacement64() == environment.1 {
            out.watch.push(format!("Windows' notes on the process at {a:x}, a debugger among them"));
        }
    }
    out.hand.extend(seen.into_iter().map(|(what, a)| format!("{what}, as at {a:x}")));
}

/// How evenly the bytes of a stretch are spread: 8 for noise, 6 or less for code.
pub fn spread(b: &[u8]) -> f64 {
    let mut n = [0u32; 256];
    for x in b {
        n[usize::from(*x)] += 1;
    }
    let all = b.len().max(1) as f64;
    n.iter().filter(|c| **c > 0).map(|c| f64::from(*c) / all).map(|p| -p * p.log2()).sum()
}

/// What a whole program says of being packed: its real code comes only when it runs.
pub fn packed(image: &Image) -> Vec<String> {
    let mut out = Vec::new();
    for s in &image.sections {
        let bytes = image.data.get(s.offset as usize..(s.offset + s.raw) as usize).unwrap_or(&[]);
        if s.code && bytes.len() >= 0x400 && spread(bytes) > 7.2 {
            out.push(format!("{} is as even as noise, which code isn't", s.name));
        }
        if s.code && s.raw == 0 && s.size > 0 {
            out.push(format!("{} has room for code and none in the file", s.name));
        }
        if s.code && s.writable && image.entry >= s.va && image.entry < s.va + s.size {
            out.push(format!("it starts in {}, which it can write to", s.name));
        }
    }
    if !image.imports.is_empty() && image.imports.len() <= 6 && image.data.len() > 0x10000 {
        out.push(format!("a program this size that asks Windows for only {} functions", image.imports.len()));
    }
    out
}

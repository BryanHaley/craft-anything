//! Signs that no compiler made a function: that a person wrote it in assembly, or that a tool
//! changed it so that it's hard to read. Each is said with where it was seen.

use crate::flow::{Code, Go};
use crate::front::Built;
use crate::image::Image;
use crate::pcode::{BoolOp, IntOp, OpCode, Space, evaluate};
use crate::shape::Target;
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

/// Whether a value says how something else compared, or drops bits: made-up numbers seldom show
/// all that can do.
fn judges(s: &Ssa, id: Id, depth: u32) -> bool {
    let n = s.node(id);
    let own = match n.kind {
        Kind::Op(OpCode::Bool(_) | OpCode::Float(_)) => true,
        Kind::Op(OpCode::Int(o)) => !matches!(
            o,
            IntOp::Add
                | IntOp::Subtract
                | IntOp::Multiply
                | IntOp::Negate
                | IntOp::Bitwise(BoolOp::And | BoolOp::Or | BoolOp::Xor | BoolOp::Negate)
                | IntOp::Extension(_)
        ),
        _ => false,
    };
    own || depth < 12 && matches!(n.kind, Kind::Op(_)) && n.ins.iter().any(|i| judges(s, *i, depth + 1))
}

/// How many operations a value is worked out with, and the things it's worked out from.
fn made_of(s: &Ssa, id: Id, leaves: &mut BTreeSet<Id>, depth: u32) -> u32 {
    let id = s.resolve(id);
    let n = s.node(id);
    match n.kind {
        Kind::Const(_) => 0,
        Kind::Op(_) if depth < 12 => 1 + n.ins.iter().map(|i| made_of(s, *i, leaves, depth + 1)).sum::<u32>(),
        _ => {
            leaves.insert(id);
            0
        }
    }
}

/// Whether bits are combined anywhere in a value.
fn twists(s: &Ssa, id: Id, depth: u32) -> bool {
    let n = s.node(id);
    matches!(n.kind, Kind::Op(OpCode::Int(IntOp::Bitwise(_)))) || depth < 12 && matches!(n.kind, Kind::Op(_)) && n.ins.iter().any(|i| twists(s, *i, depth + 1))
}

/// Arithmetic that comes to one plain operation on two numbers, or to one of them.
fn roundabout(s: &Ssa, id: Id) -> Option<&'static str> {
    let n = s.node(id);
    if n.size != 4 || !matches!(n.kind, Kind::Op(OpCode::Int(IntOp::Add | IntOp::Subtract | IntOp::Bitwise(_)))) || judges(s, id, 0) {
        return None;
    }
    let mut leaves = BTreeSet::new();
    let ops = made_of(s, id, &mut leaves, 0);
    let list: Vec<Id> = leaves.into_iter().collect();
    // Sums alone come from addresses counted from different places.
    if !twists(s, id, 0) {
        return None;
    }
    if !(3..=24).contains(&ops) || list.is_empty() || list.len() > 2 || list.iter().any(|l| s.node(*l).size != 4) {
        return None;
    }
    let mut plain = vec!["a", "b", "a + b", "a - b", "a ^ b", "a | b", "a & b"];
    let mut seed = 7;
    for _ in 0..24 {
        let mut made_up = HashMap::new();
        let v = with(s, id, &mut made_up, &mut seed, 0)? as u32;
        let a = *made_up.get(&list[0])? as u32;
        let b = list.get(1).map_or(Some(0), |l| made_up.get(l).map(|v| *v as u32))?;
        plain.retain(|f| {
            v == match *f {
                "a" => a,
                "b" => b,
                "a + b" => a.wrapping_add(b),
                "a - b" => a.wrapping_sub(b),
                "a ^ b" => a ^ b,
                "a | b" => a | b,
                _ => a & b,
            }
        });
    }
    plain.into_iter().find(|f| list.len() == 2 || *f == "a")
}

/// Something compared that comes out the same whatever it's worked out from.
fn settled(s: &Ssa, cond: Id) -> bool {
    let n = s.node(cond);
    let compares = matches!(n.kind, Kind::Op(OpCode::Int(IntOp::Equal | IntOp::NotEqual | IntOp::LessThan(_) | IntOp::LessThanOrEqual(_))));
    if !compares {
        return matches!(n.kind, Kind::Const(_)) || n.ins.first().is_some_and(|i| matches!(n.kind, Kind::Op(OpCode::Bool(_))) && settled(s, *i));
    }
    n.ins.iter().any(|x| {
        if s.constant(*x).is_some() || judges(s, *x, 0) || !twists(s, *x, 0) || made_of(s, *x, &mut BTreeSet::new(), 0) < 2 {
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

/// An address that has a fixed number taken out of it before it's called.
fn scrambled(s: &Ssa, id: Id) -> Option<&'static str> {
    let n = s.node(id);
    let xor = matches!(n.kind, Kind::Op(OpCode::Int(IntOp::Bitwise(BoolOp::Xor))));
    (xor && n.ins.iter().any(|i| s.constant(*i).is_some())).then_some("an address kept scrambled")
}

/// The numbers a phi can be, by way of other phis, how many ways there are in all, and whether it
/// comes round to itself.
fn numbers(s: &Ssa, phi: Id) -> (BTreeSet<u64>, usize, usize, bool) {
    let (mut sets, mut plain, mut all, mut round) = (BTreeSet::new(), 0, 0, false);
    let (mut seen, mut todo) = (BTreeSet::from([phi]), vec![phi]);
    while let Some(p) = todo.pop() {
        for i in &s.node(p).ins {
            let i = s.resolve(*i);
            match s.node(i).kind {
                Kind::Phi if seen.insert(i) => todo.push(i),
                Kind::Phi => round |= i == phi,
                Kind::Const(c) => {
                    sets.insert(c);
                    plain += 1;
                    all += 1;
                }
                _ => all += 1,
            }
        }
    }
    (sets, plain, all, round)
}

/// A loop that goes on, each time round, by a number that nearly every part of it sets.
fn dispatches(s: &Ssa) -> bool {
    if s.blocks.len() < 7 {
        return false;
    }
    let looked = |x: &crate::ssa::Block, phi: Id| {
        let near: Vec<&End> = std::iter::once(&x.end).chain(x.succs.iter().map(|t| &s.blocks[*t].end)).collect();
        near.iter().any(|e| match e {
            End::If { cond, .. } => s.node(*cond).ins.iter().any(|i| below(s, *i, phi, 0)),
            End::Switch { value, .. } | End::Cases { value, .. } => below(s, *value, phi, 0),
            _ => false,
        })
    };
    s.blocks.iter().any(|x| {
        x.phis.iter().any(|p| {
            let (sets, plain, all, round) = numbers(s, s.resolve(*p));
            s.resolve(*p) == *p && round && sets.len() >= 4 && plain * 10 >= all * 7 && looked(x, *p)
        })
    })
}

fn below(s: &Ssa, id: Id, what: Id, depth: u32) -> bool {
    let id = s.resolve(id);
    id == what || depth < 5 && matches!(s.node(id).kind, Kind::Op(_)) && s.node(id).ins.iter().any(|i| below(s, *i, what, depth + 1))
}

/// Everything one function's code says of itself.
pub fn of(code: &Code, built: Option<&Built>, image: &Image, processor: &str) -> Signs {
    let code = built.map_or(code, |b| &b.code);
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
    // A jump that isn't understood may go anywhere.
    let open = code.blocks.iter().any(|(_, g)| matches!(g, Go::Out(None)));
    if let Some(a) = unused(code, image, !x86 || open) {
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
    let mut said = BTreeSet::new();
    for (k, n) in b.ssa.nodes.iter().enumerate().filter(|(k, _)| live[*k]) {
        let what = match &n.kind {
            Kind::Call(c) => match c.target {
                Target::Direct(t) if image.mapped(t) && image.section(t).is_some_and(|s| !s.code && s.raw > 0) => {
                    Some("it runs what is kept as data".to_string())
                }
                Target::Pointer => n.ins.first().and_then(|i| scrambled(&b.ssa, *i)).map(str::to_string),
                _ => None,
            },
            Kind::Op(_) => roundabout(&b.ssa, k as Id).map(|f| format!("arithmetic that only comes to {f}")),
            _ => None,
        };
        if let Some(w) = what.filter(|w| said.insert(w.clone())) {
            out.shield.push(format!("{w} at {:x}", n.addr));
        }
    }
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
    let mut seen: BTreeMap<String, u32> = BTreeMap::new();
    for a in code.instructions.keys() {
        let Some(b) = image.from(*a) else { continue };
        let i = Decoder::with_ip(if long { 64 } else { 32 }, b.get(..16).unwrap_or(b), u64::from(*a), DecoderOptions::NONE).decode();
        // Later compilers make some of these for shifts and counts of bits, and all of those on wide registers.
        let usual = matches!(
            i.mnemonic(),
            Mnemonic::Lahf
                | Mnemonic::Sahf
                | Mnemonic::Bswap
                | Mnemonic::Bsr
                | Mnemonic::Bsf
                | Mnemonic::Bt
                | Mnemonic::Bts
                | Mnemonic::Btr
                | Mnemonic::Btc
                | Mnemonic::Shld
                | Mnemonic::Shrd
                | Mnemonic::Rol
                | Mnemonic::Ror
        ) || i.cpuid_features().iter().any(|f| format!("{f:?}").starts_with("SSE"));
        if !usual
            && crate::facts::by_hand(i.mnemonic())
            && !(0..i.op_count()).any(|k| i.op_register(k).is_xmm())
            && !matches!(i.mnemonic(), Mnemonic::Rdtsc | Mnemonic::Cpuid)
        {
            seen.entry(format!("`{}`, which compilers don't make", format!("{:?}", i.mnemonic()).to_lowercase())).or_insert(*a);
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

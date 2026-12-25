//! How a compiler writes: which instructions it uses next to which, how its functions start and
//! end, and what it puts between them. Learned from programs whose compiler is known, it says in
//! a moment which compilers a program could be from, whatever its source was.

use crate::any::mode;
use crate::flow::Code;
use crate::laid::Laid;
use crate::pcode::{Lifter, Op, Space};
use crate::program::Function;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// How many different things are told apart.
const KINDS: usize = 4096;

/// How often each thing was seen.
#[derive(Debug, Clone)]
pub struct Style {
    pub seen: Vec<u32>,
    pub instructions: u32,
}

fn mix(h: u64, x: u64) -> u64 {
    (h ^ x).wrapping_mul(0x0100_0000_01b3)
}

/// An instruction without what the source decides: the numbers in it, and which register.
fn shape(ops: &[Op], stack: u64) -> u64 {
    ops.iter().fold(0xcbf2_9ce4_8422_2325, |h, o| {
        let code = format!("{:?}", o.code);
        let h = code.bytes().fold(h, |h, b| mix(h, u64::from(b)));
        let place = |v: &crate::pcode::Varnode| match v.space {
            Space::Register if v.offset == stack => 1,
            Space::Register => 2,
            // Whether a number is small or an address or a mask shows in how it's written.
            Space::Const => 3 + u64::from(v.offset == 0) + 2 * u64::from(v.offset < 0x80),
            Space::Unique => 8,
            Space::Ram => 9,
        };
        o.ins.iter().chain(&o.out).fold(h, |h, v| mix(h, place(v) << 8 | u64::from(v.size)))
    })
}

impl Style {
    /// Everything in a file's functions.
    pub fn of(l: &Laid, lifter: &Lifter) -> Self {
        let mut out = Self { seen: vec![0; KINDS], instructions: 0 };
        let stack = lifter.register(lifter.processor.stack).map_or(u64::MAX, |v| v.offset);
        let add = |out: &mut Self, h: u64| out.seen[(h ^ h >> 17 ^ h >> 37) as usize % KINDS] += 1;
        for f in &l.functions {
            let end = f.at + l.extent(f.at);
            let whole = Function { entry: f.at, end, ..Function::default() };
            let Some(c) = Code::read(&l.image, &whole, &BTreeMap::new(), &BTreeSet::new(), lifter) else { continue };
            let mut each: BTreeMap<u32, Vec<Op>> = c.instructions.keys().map(|a| (*a, Vec::new())).collect();
            for o in c.ops {
                if let Some(l) = each.get_mut(&(o.addr as u32)) {
                    l.push(o);
                }
            }
            let shapes: Vec<u64> = each.values().map(|o| shape(o, stack)).collect();
            out.instructions += shapes.len() as u32;
            for s in &shapes {
                add(&mut out, *s);
            }
            for w in shapes.windows(2) {
                add(&mut out, mix(mix(1, w[0]), w[1]));
            }
            // How a function starts says the most of the flags about frames.
            if let [a, b, c, ..] = shapes[..] {
                for (k, h) in [mix(2, a), mix(mix(3, a), b), mix(mix(mix(4, a), b), c)].into_iter().enumerate() {
                    for _ in 0..=k {
                        add(&mut out, h);
                    }
                }
            }
            if let Some(b) = l.image.read(end.saturating_sub(1), 1) {
                add(&mut out, mix(5, u64::from(b[0])));
            }
            add(&mut out, mix(6, u64::from(f.at.trailing_zeros().min(5))));
        }
        out
    }

    pub fn add(&mut self, o: &Self) {
        self.seen.iter_mut().zip(&o.seen).for_each(|(a, b)| *a += b);
        self.instructions += o.instructions;
    }
}

/// What's known of one compiler with one set of flags.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Known {
    pub compiler: String,
    pub flags: String,
    pub processor: String,
    pub instructions: u32,
    /// How likely each thing is: its logarithm, in steps of a sixteenth, below nothing.
    #[serde(with = "packed")]
    pub likely: Vec<u8>,
}

/// Bytes as two letters each.
mod packed {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&v.iter().map(|b| format!("{b:02x}")).collect::<String>())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        Ok((0..s.len() / 2).filter_map(|k| u8::from_str_radix(s.get(2 * k..2 * k + 2)?, 16).ok()).collect())
    }
}

const STEP: f64 = 1.0 / 16.0;

impl Known {
    pub fn new(compiler: &str, flags: &str, processor: &str, s: &Style) -> Self {
        let all: f64 = s.seen.iter().map(|n| f64::from(*n)).sum::<f64>() + KINDS as f64 * 0.05;
        let likely = s.seen.iter().map(|n| (-((f64::from(*n) + 0.05) / all).ln() / STEP).round().clamp(0.0, 255.0) as u8).collect();
        Self { compiler: compiler.into(), flags: flags.into(), processor: processor.into(), instructions: s.instructions, likely }
    }

    /// How unlikely a program is to be from this one, for each thing seen in it.
    pub fn distance(&self, s: &Style) -> f64 {
        let n: u32 = s.seen.iter().sum();
        // What a program repeats says no more each time.
        let weight = |c: u32| f64::from(c).sqrt();
        let all: f64 = s.seen.iter().map(|c| weight(*c)).sum();
        if n == 0 { f64::MAX } else { s.seen.iter().zip(&self.likely).map(|(c, l)| weight(*c) * f64::from(*l) * STEP).sum::<f64>() / all }
    }
}

/// The compilers and flags a file could be from, the likeliest first, with how far each is.
pub fn tell<'a>(known: &'a [Known], l: &Laid, lifter: &Lifter) -> Vec<(&'a Known, f64)> {
    let s = Style::of(l, lifter);
    let mut out: Vec<(&Known, f64)> = known.iter().filter(|k| k.processor == mode(l)).map(|k| (k, k.distance(&s))).collect();
    out.sort_by(|a, b| a.1.total_cmp(&b.1));
    out
}

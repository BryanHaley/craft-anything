//! How alike a compiled function and the original's are.
//!
//! Exact means the same bytes and the same references; short of that, the share is the longest
//! common run of instructions over the longer function, addresses masked. A branch counts as its
//! kind (`share`), or as its kind and the instruction it reaches, which is how the instruction
//! matching tools count (`strict`).

use crate::object::{Compiled, Refers};
use crate::program::{Function, Program, is_padding, table_of};
use iced_x86::{Decoder, FlowControl, Instruction, Mnemonic, OpKind, Register};
use std::collections::HashMap;

/// One instruction ready to compare.
#[derive(Debug, Clone)]
pub struct Token {
    /// Its bytes with addresses blanked.
    bytes: Vec<u8>,
    /// The offset in it of each address, what that is, and whether that's a place in the function.
    pub refs: Vec<(u8, u32, bool)>,
    /// For a branch inside the function: its kind and the offset it reaches.
    branch: Option<(u32, u32)>,
    pub at: u32,
    pub text: Instruction,
}

impl Token {
    /// Whether a compiled one is the same but for what it refers to. The original may not say which
    /// of its numbers are addresses; the object does.
    pub(crate) fn like(&self, made: &Token) -> bool {
        if self.branch.map(|b| b.0) != made.branch.map(|b| b.0) {
            return false;
        }
        let bare = |t: &Token| {
            let mut b = t.bytes.clone();
            made.refs.iter().chain(&self.refs).for_each(|r| blank(&mut b, r.0 as usize));
            b
        };
        self.bytes == made.bytes || self.bytes.len() == made.bytes.len() && bare(self) == bare(made)
    }

    /// What the four bytes at `at` in it say.
    pub(crate) fn refers_to(&self, at: u8) -> Option<u32> {
        self.refs.iter().find(|r| r.0 == at).map(|r| r.1).or_else(|| word(&self.bytes, at as usize))
    }
}

/// The original's side of a comparison, made once.
#[derive(Debug, Clone, Default)]
pub struct Target {
    pub tokens: Vec<Token>,
    loose: Vec<u64>,
    strict: Vec<u64>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Score {
    pub matched: u32,
    pub strict: u32,
    pub out_of: u32,
    pub exact: bool,
    /// The first instruction that differs, by its place in the original.
    pub first: u32,
}

impl Score {
    pub fn share(&self) -> f64 {
        if self.out_of == 0 { 0.0 } else { f64::from(self.matched) / f64::from(self.out_of) }
    }

    pub fn strict_share(&self) -> f64 {
        if self.out_of == 0 { 0.0 } else { f64::from(self.strict) / f64::from(self.out_of) }
    }
}

fn hash(parts: impl std::hash::Hash) -> u64 {
    use std::hash::{BuildHasher, BuildHasherDefault, DefaultHasher};
    BuildHasherDefault::<DefaultHasher>::default().hash_one(parts)
}

fn keys(tokens: &[Token]) -> (Vec<u64>, Vec<u64>) {
    let index: HashMap<u32, usize> = tokens.iter().enumerate().map(|(i, t)| (t.at, i)).collect();
    tokens
        .iter()
        .map(|t| match t.branch {
            Some((kind, to)) => (hash((1u8, kind)), hash((2u8, kind, index.get(&to)))),
            None => {
                let h = hash((0u8, &t.bytes));
                (h, h)
            }
        })
        .unzip()
}

fn word(b: &[u8], o: usize) -> Option<u32> {
    crate::image::u32_at(b, o)
}

fn blank(b: &mut [u8], o: usize) {
    if let Some(s) = b.get_mut(o..o + 4) {
        s.fill(0);
    }
}

fn split(code: &[Instruction], bytes: &[u8], base: u32, size: u32, is_ref: &dyn Fn(&Instruction, u8) -> bool) -> Vec<Token> {
    code.iter()
        .map(|i| {
            let at = i.ip32() - base;
            let mut raw = bytes.get(at as usize..at as usize + i.len()).unwrap_or(&[]).to_vec();
            let (mut refs, mut branch) = (Vec::new(), None);
            if i.op_count() == 1 && i.op0_kind() == OpKind::NearBranch32 {
                let to = i.near_branch32().wrapping_sub(base);
                if to < size && !i.is_call_near() {
                    branch = Some((i.mnemonic() as u32, to));
                } else if raw.len() >= 5 {
                    let o = raw.len() - 4;
                    blank(&mut raw, o);
                    refs.push((o as u8, i.near_branch32(), to < size));
                }
            } else {
                for o in 1..raw.len().saturating_sub(3) {
                    if is_ref(i, o as u8) {
                        refs.push((o as u8, word(&raw, o).unwrap_or(0), false));
                        blank(&mut raw, o);
                    }
                }
            }
            Token { bytes: raw, refs, branch, at, text: *i }
        })
        .collect()
}

impl Target {
    pub fn new(p: &Program, f: &Function) -> Self {
        let code = p.instructions(f);
        let size = f.end - f.entry;
        let bytes = p.image.read(f.entry, size as usize).unwrap_or(&[]);
        let tokens = split(&code, bytes, f.entry, size, &|i, o| {
            let at = i.ip32() + u32::from(o);
            if !p.image.relocs.is_empty() {
                return p.image.relocs.contains(&at);
            }
            // The four bytes of an immediate or a displacement that lie in the program.
            let c = Decoder::with_ip(32, bytes.get((i.ip32() - f.entry) as usize..).unwrap_or(&[]), i.ip(), 0).get_constant_offsets(i);
            let imm = c.has_immediate() && c.immediate_size() == 4 && c.immediate_offset() == o as usize;
            let disp = c.has_displacement() && c.displacement_size() == 4 && c.displacement_offset() == o as usize;
            (imm || disp) && p.image.u32(at).is_some_and(|v| p.image.mapped(v))
        });
        let (loose, strict) = keys(&tokens);
        Self { tokens, loose, strict }
    }

    pub fn len(&self) -> usize {
        self.tokens.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }
}

/// The compiled function's instructions, without the tables and padding after them.
pub fn compiled_tokens(c: &Compiled) -> Vec<Token> {
    let mut code = crate::program::decode(&c.code, 0);
    let inside = |i: &Instruction| {
        (i.ip32()..i.next_ip32()).find_map(|o| match c.refs.get(&o) {
            Some((Refers::Inside(t), _)) => Some(*t),
            _ => None,
        })
    };
    if let Some(t) = code.iter().filter(|i| table_of(i).is_some()).filter_map(inside).min() {
        code.retain(|i| i.next_ip32() <= t);
        // The table is aligned with an instruction that does nothing, where nothing gets to.
        let nothing = |i: &Instruction| match i.mnemonic() {
            Mnemonic::Mov => i.op1_kind() == OpKind::Register && i.op0_register() == i.op1_register(),
            Mnemonic::Lea => i.memory_base() == i.op0_register() && i.memory_index() == Register::None && i.memory_displacement32() == 0,
            _ => false,
        };
        if let [.., end, i] = &code[..]
            && matches!(end.flow_control(), FlowControl::Return | FlowControl::UnconditionalBranch)
            && nothing(i)
        {
            code.pop();
        }
    }
    while code.last().is_some_and(is_padding) {
        code.pop();
    }
    let mut out = split(&code, &c.code, 0, c.code.len() as u32, &|i, o| c.refs.contains_key(&(i.ip32() + u32::from(o))));
    for t in &mut out {
        // A call or jump out is a reference too, whatever its placeholder says.
        for o in 1..t.bytes.len().saturating_sub(3) {
            if matches!(c.refs.get(&(t.at + o as u32)), Some((_, true))) {
                t.bytes = c.code.get(t.at as usize..t.at as usize + t.bytes.len()).unwrap_or(&[]).to_vec();
                blank(&mut t.bytes, o);
                t.branch = None;
                t.refs = vec![(o as u8, 0, false)];
            }
        }
    }
    out
}

/// The address a name made by the decompiler carries.
pub fn address_in(name: &str) -> Option<u32> {
    // `sub_00401000__14Class_00402000Fi`, `_ZN14Class_0040200012sub_00401000Ei`: C++ names say what
    // a function takes too.
    if let Some(k) = name.find("sub_").filter(|k| name.starts_with("_Z") || name.get(k + 12..k + 14) == Some("__")) {
        return u32::from_str_radix(name.get(k + 4..k + 12)?, 16).ok();
    }
    // One of an array's objects has the addresses of its constructor and its destructor.
    if let Some((which, two)) = name.strip_prefix("??").and_then(|n| n.split_once("A_")).filter(|n| matches!(n.0, "0" | "1")) {
        let (make, end) = two.split('@').next()?.split_once('_')?;
        return u32::from_str_radix(if which == "0" { make } else { end }, 16).ok();
    }
    let mut n = name;
    if let Some(r) = n.strip_prefix('?') {
        n = r.trim_start_matches(['?', '0', '1']).split('@').next()?;
    }
    // Watcom puts one at the end of a function's name.
    n = n.trim_start_matches(['_', '@']).split('@').next()?.trim_end_matches('_');
    // A callee put in front of its caller has its names made its own ([`crate::seen`]).
    if let Some((theirs, _)) = n.strip_prefix(crate::seen::OF).and_then(|r| r.rsplit_once('_')) {
        n = theirs;
    }
    let (head, hex) = n.rsplit_once('_')?;
    if !matches!(head, "sub" | "DAT" | "g" | "vt" | "C" | "P") || hex.len() != 8 {
        return None;
    }
    u32::from_str_radix(hex, 16).ok()
}

/// Whether the original's address and the compiled reference are to the same thing.
fn same(p: &Program, f: &Function, value: u32, r: &Refers, places: &mut HashMap<String, u32>) -> bool {
    let (name, add, content) = match r {
        Refers::Inside(o) => return value.wrapping_sub(f.entry) == *o,
        Refers::Symbol { name, add, content } => (name, *add, content),
    };
    if name == "__except_list" {
        return value == 0;
    }
    if let Some(a) = address_in(name) {
        return a.wrapping_add(add) == value;
    }
    if let Some(i) = name.strip_prefix("__imp_") {
        let plain = i.trim_start_matches('_').split('@').next().unwrap_or(i);
        return p.image.imports.get(&value).is_some_and(|m| m.name == i || m.name.trim_start_matches('_') == plain);
    }
    if p.names.get(&value).is_some_and(|k| k == name) {
        return true;
    }
    if let Some(c) = content
        && ["$SG", "??_C", "__real", "$T"].iter().any(|s| name.starts_with(s))
    {
        let n = match name.strip_prefix("__real@") {
            Some(h) => h.trim_end_matches('@').len() / 2,
            None => c.iter().position(|b| *b == 0).map_or(c.len(), |n| n + 1),
        };
        return c.get(..n).is_some_and(|c| p.image.read(value.wrapping_sub(add), n) == Some(c));
    }
    let at = value.wrapping_sub(add);
    *places.entry(name.clone()).or_insert(at) == at
}

/// The length of the longest common subsequence.
fn common(a: &[u64], b: &[u64]) -> u32 {
    let pre = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let (a, b) = (&a[pre..], &b[pre..]);
    let suf = a.iter().rev().zip(b.iter().rev()).take_while(|(x, y)| x == y).count();
    let (a, b) = (&a[..a.len() - suf], &b[..b.len() - suf]);
    let mut row = vec![0u32; b.len() + 1];
    for x in a {
        let mut diag = 0;
        for (j, y) in b.iter().enumerate() {
            let up = row[j + 1];
            row[j + 1] = if x == y { diag + 1 } else { up.max(row[j]) };
            diag = up;
        }
    }
    (pre + suf) as u32 + row.last().copied().unwrap_or(0)
}

fn token_same(p: &Program, f: &Function, o: &Token, m: &Token, c: &Compiled, places: &mut HashMap<String, u32>) -> bool {
    match (&o.branch, &m.branch) {
        (Some(a), Some(b)) => return a == b && o.bytes == m.bytes,
        (None, None) => {}
        _ => return false,
    }
    // The original may not say which of its numbers are addresses; the object does.
    let (mut a, mut b) = (o.bytes.clone(), m.bytes.clone());
    for (at, ..) in &m.refs {
        let i = *at as usize;
        let value = o.refs.iter().find(|r| r.0 == *at).map(|r| r.1).or_else(|| word(&a, i));
        let (Some(v), Some((r, _))) = (value, c.refs.get(&(m.at + u32::from(*at)))) else { return false };
        blank(&mut a, i);
        if !same(p, f, v, r, places) {
            return false;
        }
    }
    // An address in the original where the object has a plain number.
    for r in o.refs.iter().filter(|r| !m.refs.iter().any(|x| x.0 == r.0)) {
        if word(&b, r.0 as usize) != Some(r.1) {
            return false;
        }
        blank(&mut b, r.0 as usize);
    }
    a == b
}

/// Compare a compiled function with the original's.
pub fn compare(p: &Program, f: &Function, target: &Target, c: &Compiled) -> Score {
    let mine = compiled_tokens(c);
    let mut places = HashMap::new();
    let short = target.len().min(mine.len());
    let first = target.tokens.iter().zip(&mine).position(|(o, m)| !token_same(p, f, o, m, c, &mut places)).unwrap_or(short) as u32;
    let exact = first as usize == target.len() && target.len() == mine.len();
    let out_of = target.len().max(mine.len()) as u32;
    if exact {
        return Score { matched: out_of, strict: out_of, out_of, exact, first };
    }
    let (loose, strict) = keys(&mine);
    Score { matched: common(&target.loose, &loose), strict: common(&target.strict, &strict), out_of, exact, first }
}

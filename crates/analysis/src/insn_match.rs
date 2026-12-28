//! How far a rebuild compiles to the original's own instructions, function by function.
//!
//! Instruction matching (as decompilation projects use the term) asks for the same instructions
//! in each function, the same opcodes, registers and order, while addresses may differ: where
//! the linker put things isn't the code. So each instruction is compared as a token, its mnemonic
//! and operands, with addresses masked: memory at a fixed address, immediates that are references,
//! and calls or jumps that leave the function. A branch inside the function keeps the index of
//! the instruction it reaches, so one instruction of a different length earlier doesn't make
//! every later branch differ. A call (or a jump, or a reference) to a function paired on both
//! sides names the pair instead (`call fn#7`, the same id on both sides), so a call to the wrong
//! function is a difference; one to a function unpaired on either side is `far`. A function's matched count is the longest common subsequence of
//! the two token lists; its share is that over the longer list, so extra instructions in the
//! rebuild count against it as much as missing ones. The program's share is weighted by
//! instruction count over the original's functions in scope, a missing function counting 0.

use crate::{access_width, function_match};
use craft_anything_disasm::{Control, DisasmError, Flow, Function, Image, Insn, Mode, Op, Program};
use craft_anything_formats::{Relocation, is_label};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Functions with more instructions than this are compared on their common start and end only.
pub const MAX_INSNS: usize = 50_000;
/// The diff always looks at least this far (this many differences in one function) before it
/// counts the rest as different.
pub const MAX_EDITS: usize = 4_000;
/// The Myers search is O((n+m)·d): past [`MAX_EDITS`], a function may take as many differences
/// as keep (n+m)·d under this, so a big function that differs a lot is still diffed exactly.
pub const MAX_DIFF_WORK: usize = 200_000_000;
/// Lines shown on each side of a function's first difference.
pub const CONTEXT: usize = 6;

/// How a pair was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PairedBy {
    /// The caller said which function is which (the rebuild's map.json).
    Given,
    ExactName,
    /// `function_match` paired them on bytes or structure.
    Matcher,
    /// Their place: between the same two paired functions, the same number left unpaired on each
    /// side, taken in address order (unnamed static functions a linker keeps in order, and
    /// duplicates no other way tells apart).
    Order,
}

/// One side's function.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Side {
    #[serde(with = "craft_anything_formats::hex_addr")]
    pub entry: u64,
    pub name: String,
    pub insns: usize,
}

/// Where two functions first differ: a few tokens from each, from the same index on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Difference {
    /// The index of the first instruction that differs (both sides agree up to it).
    pub index: usize,
    pub original: Vec<String>,
    pub rebuild: Vec<String>,
    /// The differences after this one, each where both sides agree again before it: shown only
    /// the first, FDNY's small model spent sixteen answers on a prologue while the rest went unseen.
    /// A result shows [`LATER_SHOWN`] of them.
    #[serde(skip_serializing_if = "Vec::is_empty", serialize_with = "shown")]
    pub later: Vec<Difference>,
    /// What kind of difference is left over the whole function ([`wall`]), on the first only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wall: Option<String>,
    /// Where the rebuild's first instruction that differs is, in bytes from its function's entry,
    /// on the first only: what finds the source line that made it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rebuild_offset: Option<u64>,
}

/// The most differences found after the first.
const LATER: usize = 32;
/// The most of them a result shows: a model working on a function is told these after each build.
pub const LATER_SHOWN: usize = 4;

fn shown<S: serde::Serializer>(later: &[Difference], s: S) -> Result<S::Ok, S::Error> {
    s.collect_seq(later.iter().take(LATER_SHOWN))
}

/// Instructions the two sides must agree on to be back in step.
const IN_STEP: usize = 3;
/// How far ahead, on each side, a difference looks for them to be back in step.
const LOOK_AHEAD: usize = 48;

/// Where `a` and `b` are back in step after differing at `i` and `j`: the nearest pair of places,
/// by the instructions skipped, from which they agree for [`IN_STEP`] (or both end).
fn back_in_step(a: &[String], b: &[String], i: usize, j: usize) -> Option<(usize, usize)> {
    for skipped in 1..=2 * LOOK_AHEAD {
        for da in skipped.saturating_sub(LOOK_AHEAD)..=skipped.min(LOOK_AHEAD) {
            let (x, y) = (i + da, j + skipped - da);
            if x > a.len() || y > b.len() {
                continue;
            }
            let n = IN_STEP.min(a.len() - x).min(b.len() - y);
            let ends = x + n == a.len() && y + n == b.len();
            if (n == IN_STEP || ends) && a[x..x + n] == b[y..y + n] {
                return Some((x, y));
            }
        }
    }
    None
}

/// The differences after the first, which is at `i` on both sides.
fn later_differences(a: &[String], b: &[String], mut i: usize) -> Vec<Difference> {
    let mut j = i;
    let mut out = Vec::new();
    while out.len() <= LATER {
        let Some((x, y)) = back_in_step(a, b, i, j) else { break };
        // Agreeing from there, to the next difference.
        let same = a.iter().skip(x).zip(b.iter().skip(y)).take_while(|(p, q)| p == q).count();
        (i, j) = (x + same, y + same);
        if i >= a.len() && j >= b.len() {
            break;
        }
        let take = |s: &[String], k: usize| s.iter().skip(k.saturating_sub(1)).take(CONTEXT).cloned().collect();
        out.push(Difference { index: i, original: take(a, i), rebuild: take(b, j), later: Vec::new(), wall: None, rebuild_offset: None });
    }
    out.truncate(LATER);
    out
}

/// One of the original's functions, scored.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FunctionScore {
    pub original: Side,
    /// `None` when nothing in the rebuild is this function.
    pub rebuild: Option<Side>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paired_by: Option<PairedBy>,
    /// Instructions in both, in the same order.
    pub matched: usize,
    /// The longer side's count: what `matched` is out of.
    pub out_of: usize,
    pub percent: f64,
    /// Too long or too different to diff exactly: `matched` is a lower bound.
    pub approximate: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_difference: Option<Difference>,
    /// A print of the rebuild's instructions and of what they refer to: the same for two rebuilds
    /// whose function does the same with the same things, wherever a linker put it.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub print: String,
    /// Where the same instruction on both sides reads or points to another thing: the instruction
    /// itself doesn't show it, as addresses are masked. Only where the rebuild keeps the original's data in
    /// its place ([`score_programs_moved`]).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub elsewhere: Vec<Elsewhere>,
}

/// An instruction that is the same on both sides and refers to different data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Elsewhere {
    pub index: usize,
    #[serde(with = "craft_anything_formats::hex_addr")]
    pub original: u64,
    #[serde(with = "craft_anything_formats::hex_addr")]
    pub rebuild: u64,
}

/// A pair asked for by the caller: the original's function by address (`0x401000`,
/// `FUN_00401000`, `401000`) or name, and the rebuild's by name (or address).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wanted {
    pub original: String,
    pub rebuild: String,
}

/// The whole comparison.
#[derive(Debug, Clone, PartialEq, Serialize, Default)]
pub struct Score {
    /// Every function in scope, worst first.
    pub functions: Vec<FunctionScore>,
    pub matched: u64,
    pub out_of: u64,
    pub percent: f64,
    /// Functions in scope that match exactly.
    pub exact: usize,
    /// Asked-for pairs that name a function neither program has, with why.
    pub unresolved: Vec<String>,
    /// The two programs are for different processors, so nothing could match.
    pub different_processors: bool,
    /// The paired functions a call can name, for `tokens`.
    #[serde(skip)]
    pub callees: Callees,
}

/// Functions paired on both sides, each pair with one id, so a call names its callee by the
/// pair's id: the same on both sides when the callees are each other's.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Callees {
    /// The original's function entries, by pair id.
    pub original: HashMap<u64, usize>,
    /// The rebuild's function entries, by pair id.
    pub rebuild: HashMap<u64, usize>,
    /// Both sides' names for each pair, by pair id: an unlinked object calls a function by name,
    /// and may only name one the other side defines (an inline function each unit can keep).
    pub names: HashMap<String, usize>,
    /// One side is a linked program and the other an unlinked object: the object names what it
    /// reaches outside its paired functions, which the linked side knows only as a place, so a
    /// name compares as that place would (`far`, or `addr` in a memory operand).
    pub mixed: bool,
    /// The rebuild was linked with the original's data where the original has it, so what an
    /// instruction refers to can be compared by its address.
    pub data_stays: bool,
    /// Where the original has each pair's function, the first of them where it has several.
    pub places: HashMap<usize, u64>,
}

/// Which side's functions `tokens` reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Which {
    Original,
    Rebuild,
}

impl Callees {
    /// Pair two functions, unless either is paired already (the first pairing wins).
    pub fn add(&mut self, original: u64, rebuild: u64) {
        if self.original.contains_key(&original) || self.rebuild.contains_key(&rebuild) {
            return;
        }
        let id = self.original.len();
        self.original.insert(original, id);
        self.rebuild.insert(rebuild, id);
    }

    /// A token with the function it names said by its address in the original.
    fn placed(&self, token: &str) -> String {
        let Some((head, rest)) = token.split_once("fn#") else { return token.to_string() };
        let digits = rest.len() - rest.trim_start_matches(|c: char| c.is_ascii_digit()).len();
        let at = rest[..digits].parse().ok().and_then(|id| self.places.get(&id));
        at.map_or_else(|| token.to_string(), |a| format!("{head}fn@{a:x}{}", &rest[digits..]))
    }

    /// Give a moved function one id on both sides, where it was and where it is. Where it went is
    /// known, so this stands over a pairing that was only worked out.
    fn moved(&mut self, all: &[Moved]) {
        let mut next = self.original.values().chain(self.rebuild.values()).max().map_or(0, |i| i + 1);
        for m in all {
            let (a, b) = (self.original.get(&m.original).copied(), self.rebuild.get(&m.rebuild).copied());
            // One neither side paired stays a plain place: an exception handler's stub, which C
            // brings its own copy of.
            if a.is_none() && b.is_none() && !self.original.contains_key(&m.was) {
                continue;
            }
            let both = a.filter(|_| a == b);
            let id = both.unwrap_or(next);
            next += usize::from(both.is_none());
            for at in [m.was, m.original] {
                self.original.insert(at, id);
            }
            for at in [m.was, m.rebuild] {
                self.rebuild.insert(at, id);
            }
        }
    }
}

/// Most instructions in a this-adjusting thunk.
const ADJUSTOR_INSNS: u32 = 3;

/// Find a function by address (`0x…`, `FUN_…`, `sub_…`, bare hex) or name.
pub fn resolve<'a>(prog: &'a Program, what: &str) -> Option<&'a Function> {
    let w = what.trim();
    if let Some(f) = prog.function_by_name(w) {
        // MSVC names a method's this-adjusting thunks (`sub ecx,…; jmp method`) after the method;
        // when the name's first function is one, the method is another of that name that isn't.
        let adjustor = |g: &Function| g.insn_count <= ADJUSTOR_INSNS && !g.tail_calls.is_empty();
        if adjustor(f) {
            return prog.functions.values().find(|g| g.name == f.name && !adjustor(g)).or(Some(f));
        }
        return Some(f);
    }
    let hex = w.strip_prefix("0x").or_else(|| w.strip_prefix("0X")).or_else(|| w.strip_prefix("FUN_")).or_else(|| w.strip_prefix("sub_")).unwrap_or(w);
    if let Ok(addr) = u64::from_str_radix(hex, 16) {
        let at = |a: u64| prog.functions.get(&a).or_else(|| prog.function_containing(a).filter(|f| f.entry == a));
        if let Some(f) = at(addr) {
            return Some(f);
        }
        // A Thumb function's address as a pointer to it carries its low bit (`0x82e1ab1`).
        if addr & 1 == 1
            && matches!(prog.mode, craft_anything_disasm::Mode::T32 | craft_anything_disasm::Mode::A32)
            && let Some(f) = at(addr & !1)
        {
            return Some(f);
        }
    }
    // A name without its namespace (`RendererImpl::CreateView` for
    // `TglImpl::RendererImpl::CreateView`, defined under `using namespace`): the one function
    // whose name ends with it after `::`. Two names that end so are ambiguous and find neither.
    let tail = format!("::{w}");
    let mut names = prog.function_names().map(|(n, _)| n).filter(|n| n.ends_with(&tail));
    if let (Some(full), None) = (names.next(), names.next()) {
        return resolve(prog, full);
    }
    // An unlinked object's name as its compiler decorated it (`_adler32` for 32-bit x86 C,
    // `?OmniError@@YAXPBDH@Z` for Microsoft C++): the one function whose plain name is `w`, or
    // ends with `::w`.
    let mut decorated = prog.function_names().map(|(n, _)| n).filter(|n| plain_name(n).is_some_and(|p| p == w || p.ends_with(&tail)));
    match (decorated.next(), decorated.next()) {
        (Some(full), None) => prog.function_by_name(full),
        _ => None,
    }
}

/// The name a compiler's decoration stands for: C on 32-bit x86 (`_f`, stdcall `_f@8`, fastcall
/// `@f@8`), a Microsoft C++ function's qualified name (`?f@C@N@@…` is `N::C::f`), an Itanium C++
/// one (GCC, Clang: `_ZN1N1C1fEv` is `N::C::f`), or a Borland one (`@N@C@f$qv` is `N::C::f`).
/// `None` for names it doesn't take apart (operators, constructors, templates).
pub fn plain_name(name: &str) -> Option<String> {
    let ident = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if let Some(b) = name.strip_prefix("__Z").or_else(|| name.strip_prefix("_Z"))
        && b.starts_with(|c: char| c.is_ascii_digit() || c == 'N' || c == 'L')
    {
        return itanium_name(name);
    }
    if let Some((head, _)) = name.strip_prefix('@').and_then(|b| b.split_once('$')) {
        // Borland: `@Scope@Name$<arguments>`.
        let parts: Vec<&str> = head.split('@').collect();
        return parts.iter().all(|p| ident(p)).then(|| parts.join("::"));
    }
    if let Some(body) = name.strip_prefix('?') {
        let scoped = body.split_once("@@")?.0;
        let parts: Vec<&str> = scoped.split('@').collect();
        return parts.iter().all(|p| ident(p)).then(|| parts.iter().rev().copied().collect::<Vec<_>>().join("::"));
    }
    let body = name.strip_prefix('@').or_else(|| name.strip_prefix('_'))?;
    let base = match body.rsplit_once('@') {
        Some((b, n)) if n.chars().all(|c| c.is_ascii_digit()) && !n.is_empty() => b,
        Some(_) => return None,
        None if name.starts_with('@') => return None,
        None => body,
    };
    ident(base).then(|| base.to_string())
}

/// An Itanium-mangled function's qualified name (`_Z1fv`, `_ZN1N1C1fEi`; Mach-O's extra `_`),
/// without its arguments. `None` for templates, operators, constructors and anything else.
fn itanium_name(name: &str) -> Option<String> {
    let body = name.strip_prefix("__Z").or_else(|| name.strip_prefix("_Z"))?;
    let body = body.strip_prefix('L').unwrap_or(body);
    let source = |s: &str| -> Option<(String, usize)> {
        let digits = s.bytes().take_while(u8::is_ascii_digit).count();
        let n: usize = s.get(..digits)?.parse().ok()?;
        let id = s.get(digits..digits + n)?;
        (n > 0 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')).then(|| (id.to_string(), digits + n))
    };
    if let Some(mut rest) = body.strip_prefix('N') {
        rest = rest.trim_start_matches(['r', 'V', 'K']);
        let mut parts = Vec::new();
        while !rest.starts_with('E') {
            let (id, used) = source(rest)?;
            parts.push(id);
            rest = rest.get(used..)?;
        }
        return (parts.len() >= 2).then(|| parts.join("::"));
    }
    source(body).map(|(id, _)| id)
}

fn flow_target(f: &Flow) -> Option<u64> {
    match f {
        Flow::Jump { target } | Flow::Cond { target } | Flow::Call { target } => Some(*target),
        _ => None,
    }
}

/// Mask every hex number of three or more digits in operand text (for processors whose
/// operands aren't decoded into ops).
fn mask_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find("0x") {
        let (head, tail) = rest.split_at(i);
        out.push_str(head);
        let digits = tail.get(2..).unwrap_or("").chars().take_while(char::is_ascii_hexdigit).count();
        if digits >= 3 {
            out.push_str("addr");
        } else {
            out.push_str(tail.get(..2 + digits).unwrap_or(tail));
        }
        rest = tail.get(2 + digits..).unwrap_or("");
    }
    out.push_str(rest);
    out
}

/// Where an address leads, as compared: a place in this function (`@index`), a paired function
/// (`fn#id`), or anywhere else (`far`).
fn place_of(a: u64, index_of: &HashMap<u64, usize>, callees: &HashMap<u64, usize>) -> String {
    // `index_of` holds this function's own instructions, the gaps between its blocks included.
    if let Some(i) = index_of.get(&a) {
        format!("@{i}")
    } else if let Some(id) = callees.get(&a) {
        format!("fn#{id}")
    } else {
        "far".into()
    }
}

/// What a relocation in an unlinked object refers to, as compared. Objects name what they use, and
/// the same thing can be defined in one object and only named in the other (an inline function or
/// a vtable each unit may keep its own copy of), or reached by its own name in one and by a label
/// and an offset in the other: so it is compared by name (the symbol's own, or for a section and an
/// offset, the name of what is there), the paired function's `fn#id` when it is one, else
/// `sym:<name>`. A compiler's label is compared by where it leads, like data in a linked program.
/// (A tool that splits an original into objects names its data as best it can, so a label there
/// may be a named static in the source: that reads as a difference.)
fn reloc_token(r: &Relocation, f: &Function, index_of: &HashMap<u64, usize>, callees: &HashMap<u64, usize>, names: &HashMap<String, usize>) -> String {
    // A section, or a compiler's label for one (`...bss.0`), and an offset: the name of what is
    // there. A symbol of its own: its name; a label (`@123` for a string) has none worth comparing.
    let name = match r.symbol.as_deref() {
        None => r.target_name.as_deref(),
        Some(s) if s.starts_with('.') && !s.starts_with(".L") => r.target_name.as_deref(),
        Some(s) => Some(s).filter(|n| !is_label(n)),
    };
    // A function's call to itself is a place in it, as a linked program sees it (`@0`).
    if let Some(t) = r.target.filter(|t| index_of.contains_key(t)) {
        return place_of(t, index_of, callees);
    }
    if r.symbol.as_deref() == Some(f.name.as_str()) {
        return place_of(f.entry, index_of, callees);
    }
    if let Some(n) = name {
        if let Some(id) = names.get(n) {
            return format!("fn#{id}");
        }
        if !r.target.is_some_and(|t| f.contains(t)) {
            return format!("sym:{}", unnumbered(n));
        }
    }
    r.target.map_or_else(|| "far".into(), |t| place_of(t, index_of, callees))
}

/// A name without the number a compiler adds to tell a function's local statics apart
/// (CodeWarrior's `init$2002`, GCC's `buf.1234`): it counts up through the whole unit, so the same
/// static gets another number when anything before it changes.
fn unnumbered(name: &str) -> &str {
    let digits = name.len() - name.trim_end_matches(|c: char| c.is_ascii_digit()).len();
    match name.get(..name.len() - digits) {
        Some(head) if digits > 0 && (head.ends_with('$') || head.ends_with('.')) && head.len() > 1 => head,
        _ => name,
    }
}

/// One instruction as compared: mnemonic and operands, addresses masked. `relocated` is what the
/// relocation inside it refers to ([`reloc_token`]), in an unlinked object: its address field is a
/// placeholder, which that takes the place of. In an unlinked object (`linked` false) only a
/// relocation makes an operand an address: what the decoder worked out from the placeholders
/// (an address built from `lis` and `addi` of zeros) is a number like any other. In a linked
/// program an immediate is an address only where `mapped` says the program has something there:
/// a large constant (a hash's multiplier) that changed is a difference, not an address that moved.
fn token(
    insn: &Insn,
    index_of: &HashMap<u64, usize>,
    callees: &HashMap<u64, usize>,
    relocated: Option<String>,
    linked: bool,
    mapped: &dyn Fn(u64) -> bool,
) -> String {
    let target = flow_target(&insn.flow);
    // An offset from fs or gs is into the thread's own block (`fs:[0]`, the exception list), never
    // the program: a relocation an object gives it (to `__except_list`) leaves it a number.
    let thread = insn.ops.iter().any(|op| matches!(op, Op::Mem(m) if matches!(m.seg.as_deref(), Some("fs" | "gs"))));
    let relocated = relocated.filter(|_| !thread);
    let place = |a: u64| place_of(a, index_of, callees);
    // An address operand: what the relocation names, else its place.
    let addr = |a: u64| relocated.clone().unwrap_or_else(|| place(a));
    if insn.ops.is_empty() {
        let ops = match (target, &relocated) {
            (_, Some(r)) => r.clone(),
            (Some(t), None) => place(t),
            (None, None) => mask_text(&insn.operands),
        };
        return if ops.is_empty() { insn.mnemonic.to_ascii_lowercase() } else { format!("{} {ops}", insn.mnemonic.to_ascii_lowercase()) };
    }
    let mut replaced = false;
    let mut ops: Vec<String> = insn
        .ops
        .iter()
        .map(|op| match op {
            Op::Reg(r) => r.to_ascii_lowercase(),
            // A register shifted or extended before use: the shift and its amount are part of
            // the instruction.
            Op::Shifted { reg, shift, amount } => format!("{} {shift:?} #{amount}", reg.to_ascii_lowercase()).to_ascii_lowercase(),
            Op::Imm(v) if u64::try_from(*v).is_ok_and(|a| (linked && insn.refs.contains(&a) && mapped(a)) || target == Some(a)) => {
                replaced = true;
                u64::try_from(*v).map(addr).unwrap_or_else(|_| "addr".into())
            }
            Op::Imm(v) => format!("{v:#x}"),
            // In an unlinked object, an address the decoder built from a placeholder (PowerPC's
            // `lis`) is a number unless a relocation or a branch makes it one.
            Op::Addr(a) if !linked && relocated.is_none() && target != Some(*a) => format!("{a:#x}"),
            Op::Addr(a) => {
                replaced = true;
                addr(*a)
            }
            Op::Mem(m) => {
                let seg = m.seg.as_deref().map(|s| format!("{s}:")).unwrap_or_default();
                if m.addr.is_some() && (linked || relocated.is_some()) {
                    replaced = true;
                    // A linked program's memory operand is `addr` wherever it points.
                    let at = relocated.as_deref().filter(|r| *r != "far").unwrap_or("addr");
                    format!("{seg}[{at}]/{}", m.size)
                } else {
                    let base = m.base.as_deref().unwrap_or("");
                    let index = m.index.as_deref().map(|i| format!("+{i}*{}", m.scale)).unwrap_or_default();
                    let step = if m.step != 0 { format!("{:+}", m.step) } else { String::new() };
                    // A table in the program indexed by a register (`[eax*4+0x403edc]`): its
                    // address moves with the layout, like an absolute one. A small one is an offset
                    // into a frame or a structure even where the program maps low addresses.
                    let disp = match u64::try_from(m.disp) {
                        Ok(a) if linked && a >= 0x1_0000 && mapped(a) => "+addr".to_string(),
                        _ => format!("{:+#x}", m.disp),
                    };
                    format!("{seg}[{base}{index}{disp}]/{}{step}", m.size)
                }
            }
        })
        .collect();
    // No operand looked like an address (PowerPC's `lis r3,0`, a MIPS `lui`): the relocated field
    // is the last immediate or displacement.
    if let Some(r) = &relocated
        && !replaced
        && let Some(i) = insn.ops.iter().rposition(|op| matches!(op, Op::Imm(_) | Op::Mem(_)))
        && let (Some(slot), Some(op)) = (ops.get_mut(i), insn.ops.get(i))
    {
        *slot = match op {
            Op::Mem(m) => format!("[{}+{r}]/{}", m.base.as_deref().unwrap_or(""), m.size),
            _ => r.clone(),
        };
    }
    format!("{} {}", insn.mnemonic.to_ascii_lowercase(), ops.join(","))
}

/// The code after a call that analysis left out, decoded in a line: the `pop; ret` after a call one
/// side knows never returns (because its name says so) is still the function's bytes, so both sides
/// compare the same ones. Only code right after a call is filled (elsewhere a gap is data, such as an
/// ARM literal pool): between two blocks when its instructions end exactly where the next starts,
/// and after the last instruction up to a return or jump, never into another function. Padding
/// (`int3`, `nop`) isn't code.
fn fill_gaps(img: &Image, prog: &Program, insns: &mut Vec<Insn>) {
    use craft_anything_disasm::{Flow, Kind};
    let is_call = |i: &Insn| matches!(i.flow, Flow::Call { .. } | Flow::IndirectCall { .. });
    let padding = |run: &[Insn]| run.iter().all(|i| matches!(i.kind, Kind::Nop) || i.mnemonic.eq_ignore_ascii_case("int3"));
    // Decode from `at` while `more` says so, at most 64 instructions; where it stopped, and what.
    let decode_run = |mut at: u64, more: &dyn Fn(u64, &[Insn]) -> bool| {
        let mut run: Vec<Insn> = Vec::new();
        while run.len() < 64 && more(at, &run) {
            match img.decode(at, true) {
                Some(i) if i.len > 0 => {
                    at = i.end();
                    run.push(i);
                }
                _ => break,
            }
        }
        (at, run)
    };
    let mut found = Vec::new();
    for w in insns.windows(2) {
        let (Some(a), Some(b)) = (w.first(), w.get(1)) else { continue };
        let end = b.addr;
        if !is_call(a) || end <= a.end() || end - a.end() > 256 {
            continue;
        }
        let (at, run) = decode_run(a.end(), &|at, _| at < end);
        if at == end && !padding(&run) {
            found.extend(run);
        }
    }
    if let Some(last) = insns.last().filter(|i| is_call(i)) {
        let ends = |i: &Insn| matches!(i.flow, Flow::Jump { .. } | Flow::IndirectJump { .. } | Flow::Return);
        let (_, run) = decode_run(last.end(), &|at, run| !prog.functions.contains_key(&at) && run.len() < 16 && !run.last().is_some_and(ends));
        if run.last().is_some_and(ends) && !padding(&run) {
            found.extend(run);
        }
    }
    if !found.is_empty() {
        insns.extend(found);
        insns.sort_by_key(|i| i.addr);
        insns.dedup_by_key(|i| i.addr);
    }
}

/// A function's instructions as tokens, in address order, calls named by `pairs` (`score.callees`;
/// an empty one leaves every call `far`) as `side` sees them.
pub fn tokens(img: &Image, prog: &Program, f: &Function, pairs: &Callees, side: Which) -> Vec<String> {
    placed_tokens(img, prog, f, pairs, side).0
}

/// [`tokens`], and each one's address.
fn placed_tokens(img: &Image, prog: &Program, f: &Function, pairs: &Callees, side: Which) -> (Vec<String>, Vec<u64>) {
    let callees = match side {
        Which::Original => &pairs.original,
        Which::Rebuild => &pairs.rebuild,
    };
    let mut insns = prog.instructions(img, f, true);
    insns.sort_by_key(|i| i.addr);
    insns.dedup_by_key(|i| i.addr);
    fill_gaps(img, prog, &mut insns);
    insns.truncate(MAX_INSNS);
    let index_of: HashMap<u64, usize> = insns.iter().enumerate().map(|(i, x)| (x.addr, i)).collect();
    let linked = img.bin.kind != "relocatable";
    let places = insns.iter().map(|i| i.addr).collect();
    let tokens = insns
        .iter()
        .map(|i| {
            let relocated = img.bin.relocation_in(i.addr, u64::from(i.len)).map(|r| reloc_token(r, f, &index_of, callees, &pairs.names));
            // Against a linked program, a name is the place that program sees.
            let relocated = relocated.map(|t| if pairs.mixed && t.starts_with("sym:") { "far".to_string() } else { t });
            // Against an object, which shows every constant as a number, a linked program loaded
            // at 0 (a PIE, a shared object) maps small constants too: as for displacements, a
            // small one is a number.
            let floor = if pairs.mixed && linked { 0x1_0000 } else { 0 };
            token(i, &index_of, callees, relocated, linked, &|a| a >= floor && img.is_mapped(a))
        })
        .collect();
    (tokens, places)
}

/// How functions are scored, counted up when the same two come to another score: those kept from
/// before are then not to be held against new ones. 2: a jump by where it leads ([`jumps_as_in`]).
/// 3: a split's functions are each compiled without the others' bodies. 4: those whose compiler
/// passed them arguments in registers it chose are compiled static, as it only does for those.
pub const SCORING: u32 = 4;

/// The most work lining two functions up ([`jumps_as_in`]) takes, in instructions times
/// instructions; bigger ones have their jumps compared by number.
const LINED_UP: usize = 2_000_000;

/// `t`'s jump target, the number after its last `@`, and what is before it.
fn jump(t: &str) -> Option<(&str, usize)> {
    let (head, n) = t.rsplit_once('@')?;
    n.parse().ok().map(|n| (head, n))
}

/// A rebuild's instructions `b` with each jump's target said as the original's `a` says it, where
/// the two lead to the same place once lined up: a token names a target by its number, so one
/// instruction missing made every jump past it differ. FDNY's sub_10003be0, two places from its
/// original, stood at 116 of 125 for it, was told of ten differences, and came to 121 by an
/// instruction put in that only filled the gap. One that leads elsewhere is marked (`@?41`), so
/// it is never the same by its number alone. The same as before when `a` and `b` are the same.
pub fn jumps_as_in(a: &[String], b: &[String]) -> Vec<String> {
    if a == b || a.is_empty() || b.is_empty() || a.len().saturating_mul(b.len()) > LINED_UP {
        return b.to_vec();
    }
    let bare = |s: &[String]| -> Vec<String> { s.iter().map(|t| jump(t).map_or_else(|| t.clone(), |(head, _)| format!("{head}@"))).collect() };
    let (x, y) = (bare(a), bare(b));
    // The longest run of instructions in both, from each place to the end.
    let wide = y.len() + 1;
    let mut longest = vec![0u32; (x.len() + 1) * wide];
    for i in (0..x.len()).rev() {
        for j in (0..y.len()).rev() {
            longest[i * wide + j] = if x[i] == y[j] { longest[(i + 1) * wide + j + 1] + 1 } else { longest[(i + 1) * wide + j].max(longest[i * wide + j + 1]) };
        }
    }
    let mut pairs = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < x.len() && j < y.len() {
        if x[i] == y[j] {
            pairs.push((i, j));
            (i, j) = (i + 1, j + 1);
        } else if longest[(i + 1) * wide + j] >= longest[i * wide + j + 1] {
            i += 1;
        } else {
            j += 1;
        }
    }
    // Two targets are one place when as many of the instructions in both come before each.
    let before_a = |n: usize| pairs.partition_point(|(i, _)| *i < n);
    let before_b = |n: usize| pairs.partition_point(|(_, j)| *j < n);
    let mut out = b.to_vec();
    for (i, j) in &pairs {
        if let (Some((_, to)), Some((head, by))) = (jump(&a[*i]), jump(&b[*j])) {
            out[*j] = if before_a(to) == before_b(by) { a[*i].clone() } else { format!("{head}@?{by}") };
        }
    }
    out
}

/// The longest common subsequence's length, and whether it's exact (false: too many edits, and
/// the count is the common start and end only).
pub fn common_length(a: &[String], b: &[String]) -> (usize, bool) {
    let pre = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let (a, b) = (a.get(pre..).unwrap_or(&[]), b.get(pre..).unwrap_or(&[]));
    let suf = a.iter().rev().zip(b.iter().rev()).take_while(|(x, y)| x == y).count();
    let (a, b) = (a.get(..a.len() - suf).unwrap_or(&[]), b.get(..b.len() - suf).unwrap_or(&[]));
    let fixed = pre + suf;
    if a.is_empty() || b.is_empty() {
        return (fixed, true);
    }
    // Myers: the fewest insertions and deletions d; the common part is (n + m - d) / 2.
    let (n, m) = (a.len() as isize, b.len() as isize);
    let budget = (MAX_DIFF_WORK / (a.len() + b.len())).max(MAX_EDITS);
    let max = (n + m).min(budget as isize);
    let off = max + 1;
    let mut v = vec![0isize; (2 * max + 3) as usize];
    for d in 0..=max {
        let mut k = -d;
        while k <= d {
            let at = |k: isize| (k + off) as usize;
            let mut x = if k == -d || (k != d && v.get(at(k - 1)).copied().unwrap_or(0) < v.get(at(k + 1)).copied().unwrap_or(0)) {
                v.get(at(k + 1)).copied().unwrap_or(0)
            } else {
                v.get(at(k - 1)).copied().unwrap_or(0) + 1
            };
            let mut y = x - k;
            while x < n && y < m && a.get(x as usize) == b.get(y as usize) {
                x += 1;
                y += 1;
            }
            if let Some(slot) = v.get_mut(at(k)) {
                *slot = x;
            }
            if x >= n && y >= m {
                return (fixed + ((n + m - d) / 2) as usize, true);
            }
            k += 2;
        }
    }
    (fixed, false)
}

fn first_difference(a: &[String], b: &[String], mode: Option<Mode>) -> Option<Difference> {
    let index = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    if index == a.len() && index == b.len() {
        return None;
    }
    let from = index.saturating_sub(1);
    let take = |s: &[String]| s.iter().skip(from).take(CONTEXT).cloned().collect();
    Some(Difference { index, original: take(a), rebuild: take(b), later: later_differences(a, b, index), wall: wall(a, b, mode), rebuild_offset: None })
}

/// The kind of difference left between the original's instructions `a` and a rebuild's `b`, the
/// first that applies in the order a source change explains them (calls, then branches, then the
/// count, then order, then operands), said with what that kind comes from. Matching projects
/// classify a function's remaining difference before changing its source, as each kind has its
/// own causes: a register-only difference is never fixed by restructuring, and a missing call
/// never by renaming variables. A load or store of another width is named beside any of them, as it
/// comes from one type whatever else differs. None when they are the same.
pub fn wall(a: &[String], b: &[String], mode: Option<Mode>) -> Option<String> {
    if a == b {
        return None;
    }
    let width = mode.and_then(|m| width_difference(a, b, m));
    // As many instructions, and every one that differs by more than registers is of another width.
    if let (Some((said, all)), true) = (&width, a.len() == b.len())
        && *all
    {
        return Some(format!("width: {said}"));
    }
    let kind = kind_of_difference(a, b);
    Some(match width {
        Some((said, _)) => format!("{kind} Also a width: {said}"),
        None => kind,
    })
}

/// The first load or store the two make of the same thing at another width or sign, said with what
/// that comes from, and whether nothing but widths (and registers) differs.
fn width_difference(a: &[String], b: &[String], mode: Mode) -> Option<(String, bool)> {
    let (mut i, mut j) = (0, 0);
    let mut found = None;
    let mut all = true;
    // Only instructions at the same place in a run that differs are one another's.
    while let (Some(x), Some(y)) = (a.get(i), b.get(j)) {
        if x == y {
            (i, j) = (i + 1, j + 1);
            continue;
        }
        let (next_i, next_j) = back_in_step(a, b, i, j).unwrap_or((a.len(), b.len()));
        for (k, (x, y)) in a[i..next_i].iter().zip(&b[j..next_j]).enumerate() {
            match access_width::difference(mode, x, y) {
                Some((original, rebuild)) => {
                    found = found.or_else(|| {
                        Some(format!(
                            "at instruction {} the original {original} (`{x}`) and yours {rebuild} (`{y}`). The type of the field, variable or pointer it goes through is narrower, wider or of the other sign than the original's, or a cast is.",
                            i + k
                        ))
                    });
                }
                None => all &= without_registers(x) == without_registers(y),
            }
        }
        all &= next_i - i == next_j - j;
        (i, j) = (next_i, next_j);
    }
    found.map(|f| (f, all))
}

/// [`wall`]'s kind, for two that differ.
fn kind_of_difference(a: &[String], b: &[String]) -> String {
    let op = |t: &String| t.split(' ').next().unwrap_or("").to_string();
    let is_call = |t: &String| {
        let m = op(t);
        m.starts_with("call") || m == "bl" || m == "blx" || m == "jal" || m == "jalr" || m == "bctrl"
    };
    let calls = |s: &[String]| -> Vec<String> { s.iter().filter(|t| is_call(t)).cloned().collect() };
    let (ca, cb) = (calls(a), calls(b));
    if ca != cb {
        let how = if ca.len() == cb.len() {
            "the same number, to other functions or in another order".to_string()
        } else {
            format!("the original makes {}, yours {}", ca.len(), cb.len())
        };
        return format!(
            "calls: the calls differ ({how}). A call too many or too few, or one made inline instead, comes from which functions the source calls (or a macro or inline function), not from how its expressions are written."
        );
    }
    let branches = |s: &[String]| s.iter().filter(|t| !is_call(t) && t.contains('@')).count();
    let (ba, bb) = (branches(a), branches(b));
    if ba != bb {
        return format!(
            "branches: the original has {ba} jumps within the function, yours {bb}. The shape of its ifs, loops, switch and early returns differs, or a condition written another way (&&, ||, ?:)."
        );
    }
    if a.len() != b.len() {
        return format!(
            "instructions: the original has {} and yours {}, with the same calls and jumps. A statement or a part of an expression more or less, a cast or a type of another size or sign, or a value kept in a variable instead of computed again.",
            a.len(),
            b.len()
        );
    }
    let (mut sa, mut sb) = (a.to_vec(), b.to_vec());
    sa.sort();
    sb.sort();
    if sa == sb {
        return "order: the same instructions, in another order. The order of the source's statements, or of an expression's parts (which operand first), or where a value is computed.".to_string();
    }
    let ops_a: Vec<String> = a.iter().map(op).collect();
    let ops_b: Vec<String> = b.iter().map(op).collect();
    if ops_a != ops_b {
        return "instructions: as many as the original's, with the same calls and jumps, but other instructions in places. An operation written another way (a shift for a multiply, a compare against another constant), a type of another size or sign, or a cast.".to_string();
    }
    // The same instructions in the same order: only operands differ.
    let differing: Vec<(&String, &String)> = a.iter().zip(b).filter(|(x, y)| x != y).collect();
    if differing.iter().all(|(x, y)| without_registers(x) == without_registers(y)) {
        return "registers: the same instructions in the same order, differing only in which registers they use. The compiler's choice of registers, which the order the locals are declared in, a temporary more or less, or an expression's shape decides; never a different structure.".to_string();
    }
    if differing.iter().all(|(x, y)| without_stack(&without_registers(x)) == without_stack(&without_registers(y))) {
        return "stack: the same instructions in the same order, differing in stack offsets. The locals: how many, their sizes and types, the order they are declared in, or an array's length.".to_string();
    }
    let kind = "operands: the same instructions in the same order, differing in constants or what they address. A value, a structure member's offset, or which global or data it uses.";
    match shifted_address(&differing) {
        Some((original, by)) => format!(
            "{kind} Yours is {by:#x} past the original's {original:#x}. When a loop walks an array of structures, the compiler can point at the field it reads instead of at the structure: if that field is {by:#x} into yours, the array starts at {:#x}, not at {original:#x}.",
            original - by,
        ),
        None => kind.to_string(),
    }
}

/// Where an array the source names at one of its fields is, and where it starts, by a difference's
/// instructions (`original` and `rebuild`, beside each other) when that is all that differs there.
pub fn array_start(original: &[String], rebuild: &[String]) -> Option<(u64, u64)> {
    let differing: Vec<(&String, &String)> = original.iter().zip(rebuild).filter(|(x, y)| x != y).collect();
    let (at, by) = shifted_address(&differing).filter(|_| original.len() == rebuild.len())?;
    Some((u64::try_from(at).ok()?, u64::try_from(at - by).ok()?))
}

/// The first address of the original's, and how far past it the rebuild's is, when every one of
/// `differing` differs only in one address, by the same small amount.
fn shifted_address(differing: &[(&String, &String)]) -> Option<(i64, i64)> {
    // Below this a number is a value or an offset; a field is no farther than this into a structure.
    const ADDRESS: i64 = 0x1_0000;
    const FIELD: i64 = 0x400;
    let number = |w: &str| i64::from_str_radix(w.strip_prefix("0x")?, 16).ok();
    let split = |t: &str| t.split(|c: char| !c.is_ascii_alphanumeric()).map(str::to_string).collect::<Vec<_>>();
    let mut found: Option<(i64, i64)> = None;
    for (x, y) in differing {
        let (a, b) = (split(x), split(y));
        if a.len() != b.len() {
            return None;
        }
        let mut others = a.iter().zip(&b).filter(|(p, q)| p != q);
        let (p, q) = others.next()?;
        let (p, q) = (number(p)?, number(q)?);
        let by = q - p;
        if others.next().is_some() || p < ADDRESS || !(1..=FIELD).contains(&by) || found.is_some_and(|(_, d)| d != by) {
            return None;
        }
        found = found.or(Some((p, by)));
    }
    found
}

/// Whether `w`, a word of an operand, is a register's name (x86's, ARM's, MIPS's, PowerPC's).
fn is_register(w: &str) -> bool {
    const NAMED: &[&str] = &[
        "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "ax", "bx", "cx", "dx", "si", "di",
        "bp", "sp", "al", "ah", "bl", "bh", "cl", "ch", "dl", "dh", "sil", "dil", "bpl", "spl", "st", "lr", "fp", "ip",
    ];
    if NAMED.contains(&w) {
        return true;
    }
    let w = w.strip_prefix('$').unwrap_or(w);
    // r0-r31 (with x86-64's d/w/b), x0-x30, w0-w30, f0-f31, a0-a7, d0-d7, st0-st7, xmm0-xmm15,
    // and MIPS's $t0, $s1, $v0 and the like.
    let (head, digits) = w.split_at(w.find(|c: char| c.is_ascii_digit()).unwrap_or(w.len()));
    let tail = digits.trim_start_matches(|c: char| c.is_ascii_digit());
    let numbered = !digits.is_empty() && digits.len() - tail.len() <= 2;
    numbered && matches!((head, tail), ("r", "" | "d" | "w" | "b") | ("x" | "w" | "f" | "a" | "d" | "st" | "xmm" | "t" | "s" | "v" | "k", ""))
}

/// A token with its register names as `R`.
pub fn without_registers(t: &str) -> String {
    let mut out = String::with_capacity(t.len());
    let mut word = String::new();
    let flush = |word: &mut String, out: &mut String| {
        out.push_str(if is_register(word) { "R" } else { word });
        word.clear();
    };
    for c in t.chars() {
        if c.is_ascii_alphanumeric() || c == '_' || c == '$' {
            word.push(c);
        } else {
            flush(&mut word, &mut out);
            out.push(c);
        }
    }
    flush(&mut word, &mut out);
    out
}

/// A register-free token ([`without_registers`]) with a register-based memory operand's offset
/// left out (`[R-0x14]` and `-0x14(R)` are `[R]`): where in the frame a local is.
fn without_stack(t: &str) -> String {
    let mut out = String::with_capacity(t.len());
    let mut rest = t;
    while let Some(at) = rest.find("[R") {
        out.push_str(&rest[..at + 2]);
        rest = &rest[at + 2..];
        if let Some(r) = rest.strip_prefix('+').or_else(|| rest.strip_prefix('-')).and_then(|r| r.strip_prefix("0x")) {
            let hex = r.trim_start_matches(|c: char| c.is_ascii_hexdigit());
            if hex.starts_with(']') {
                rest = hex;
            }
        }
    }
    out.push_str(rest);
    // AT&T and MIPS form: `-0x14(R)`.
    let mut s = String::with_capacity(out.len());
    for part in out.split_inclusive([',', ' ']) {
        let (body, sep) = part.strip_suffix([',', ' ']).map_or((part, ""), |b| (b, &part[b.len()..]));
        let base = body.trim_start_matches('-').trim_start_matches("0x").trim_start_matches(|c: char| c.is_ascii_hexdigit());
        if base.starts_with("(R") && base.len() < body.len() {
            s.push_str(base);
        } else {
            s.push_str(body);
        }
        s.push_str(sep);
    }
    s
}

fn side(f: &Function, insns: usize) -> Side {
    Side { entry: f.entry, name: f.name.clone(), insns }
}

/// How much of what an address holds tells it from another.
const HELD: usize = 32;

/// What is at an address: a string whole, else its first bytes. A constant the compiler keeps is
/// the same one wherever it is.
fn held(img: &Image, a: u64) -> Option<Vec<u8>> {
    let mut b = img.read(a, HELD).or_else(|| img.read(a, 8)).or_else(|| img.read(a, 4))?.to_vec();
    match b.iter().position(|c| *c == 0) {
        Some(n) if n >= 4 && b[..n].iter().all(|c| c.is_ascii_graphic() || c.is_ascii_whitespace()) => b.truncate(n + 1),
        Some(_) => b.truncate(8),
        None => {}
    }
    Some(b)
}

/// Whether what is at an address is itself the address of code, as a table of cases is.
fn leads_to_code(img: &Image, a: u64) -> bool {
    img.read(a, 4).and_then(|b| b.try_into().ok()).is_some_and(|b| img.is_exec(u64::from(u32::from_le_bytes(b))))
}

/// The data each instruction refers to, by the instruction's place in the function.
fn data_referred(img: &Image, prog: &Program, f: &Function, places: &[u64], callees: &HashMap<u64, usize>) -> BTreeMap<usize, Vec<u64>> {
    let at: HashMap<u64, usize> = places.iter().enumerate().map(|(k, a)| (*a, k)).collect();
    let mut out: BTreeMap<usize, Vec<u64>> = BTreeMap::new();
    for i in prog.instructions(img, f, true) {
        let Some(k) = at.get(&i.addr) else { continue };
        let refs =
            i.refs.iter().copied().filter(|a| img.is_mapped(*a) && !img.is_exec(*a) && !at.contains_key(a) && !callees.contains_key(a) && !f.contains(*a));
        let refs: Vec<u64> = refs.filter(|a| flow_target(&i.flow) != Some(*a)).collect();
        if !refs.is_empty() {
            out.insert(*k, refs);
        }
    }
    out
}

/// Score one pair, calls named by `callees`.
pub fn score_pair(original: (&Image, &Program, &Function), rebuild: (&Image, &Program, &Function), by: PairedBy, callees: &Callees) -> FunctionScore {
    let (a, places_a) = placed_tokens(original.0, original.1, original.2, callees, Which::Original);
    let (b, places) = placed_tokens(rebuild.0, rebuild.1, rebuild.2, callees, Which::Rebuild);
    let (mut elsewhere, mut print) = (Vec::new(), String::new());
    if callees.data_stays {
        let theirs = data_referred(original.0, original.1, original.2, &places_a, &callees.original);
        let ours = data_referred(rebuild.0, rebuild.1, rebuild.2, &places, &callees.rebuild);
        // What isn't at the same place in both is the rebuild's own copy, told by what it holds.
        let same = |x: u64, y: u64| x == y || held(original.0, x).is_some_and(|h| Some(h) == held(rebuild.0, y));
        for (k, _) in a.iter().zip(&b).enumerate().filter(|(_, (x, y))| x == y) {
            if let (Some(p), Some(q)) = (theirs.get(&k), ours.get(&k))
                && p.len() == q.len()
                && let Some((p, q)) = p.iter().zip(q).find(|(p, q)| !same(**p, **q))
            {
                elsewhere.push(Elsewhere { index: k, original: *p, rebuild: *q });
            }
        }
        // A pair's number is only good within one comparison; where the original has it stays.
        let mut whole = b.iter().map(|t| callees.placed(t)).collect::<Vec<_>>().join("\n");
        for (k, list) in &ours {
            for y in list {
                // What is there in both is the original's own; else the rebuild put something there.
                let at = if held(original.0, *y) == held(rebuild.0, *y) {
                    format!("{y:x}")
                } else if leads_to_code(rebuild.0, *y) {
                    // A switch's: where its cases are moves with every function before this one, and
                    // the code they lead to is compared itself.
                    "cases".into()
                } else {
                    format!("{:?}", held(rebuild.0, *y))
                };
                whole.push_str(&format!("\n{k}:{at}"));
            }
        }
        print = craft_anything_evidence::sha256_hex(whole.as_bytes()).chars().take(16).collect();
    }
    let b = jumps_as_in(&a, &b);
    let mut first = first_difference(&a, &b, Some(rebuild.1.mode));
    if let Some(d) = &mut first {
        d.rebuild_offset = places.get(d.index).and_then(|p| p.checked_sub(rebuild.2.entry));
    }
    let (matched, exact) = common_length(&a, &b);
    let out_of = a.len().max(b.len());
    FunctionScore {
        original: side(original.2, a.len()),
        rebuild: Some(side(rebuild.2, b.len())),
        paired_by: Some(by),
        matched,
        out_of,
        percent: percent(matched as u64, out_of as u64),
        approximate: !exact || a.len() >= MAX_INSNS || b.len() >= MAX_INSNS,
        first_difference: first,
        print,
        elsewhere,
    }
}

/// Pair what names and the matcher left unpaired by place. The pairs that keep their order on both
/// sides (the longest run whose rebuild entries rise with the original's) are anchors; between two
/// neighbouring anchors (and before the first, after the last), when each side has the same number
/// of unpaired functions, they pair in address order. A gap with different counts stays unpaired.
fn order_pairs(original: &Program, rebuild: &Program, paired: &BTreeMap<u64, (u64, PairedBy)>) -> Vec<(u64, u64)> {
    // The longest increasing run of rebuild entries, by patience sorting, with predecessors.
    let anchors: Vec<(u64, u64)> = paired.iter().map(|(o, (r, _))| (*o, *r)).collect();
    let mut tails: Vec<usize> = Vec::new();
    let mut prev: Vec<Option<usize>> = vec![None; anchors.len()];
    for (i, (_, r)) in anchors.iter().enumerate() {
        let at = tails.partition_point(|&t| anchors.get(t).is_some_and(|a| a.1 < *r));
        if let Some(p) = prev.get_mut(i) {
            *p = at.checked_sub(1).and_then(|p| tails.get(p).copied());
        }
        if at == tails.len() {
            tails.push(i);
        } else if let Some(t) = tails.get_mut(at) {
            *t = i;
        }
    }
    let mut kept = Vec::with_capacity(tails.len());
    let mut at = tails.last().copied();
    while let Some(i) = at {
        if let Some(a) = anchors.get(i) {
            kept.push(*a);
        }
        at = prev.get(i).copied().flatten();
    }
    kept.reverse();
    let taken: BTreeSet<u64> = paired.values().map(|(r, _)| *r).collect();
    let free_o: Vec<u64> = original.functions.values().filter(|f| f.thunk_of.is_none() && !paired.contains_key(&f.entry)).map(|f| f.entry).collect();
    let free_r: Vec<u64> = rebuild.functions.values().filter(|f| f.thunk_of.is_none() && !taken.contains(&f.entry)).map(|f| f.entry).collect();
    // Both lists are in address order (the functions map is), so a gap is a slice of each.
    let between = |free: &[u64], lo: Option<u64>, hi: Option<u64>| -> Vec<u64> {
        let from = lo.map_or(0, |l| free.partition_point(|e| *e <= l));
        let to = hi.map_or(free.len(), |h| free.partition_point(|e| *e < h));
        free.get(from..to.max(from)).unwrap_or(&[]).to_vec()
    };
    let mut out = Vec::new();
    for g in 0..=kept.len() {
        let lo = g.checked_sub(1).and_then(|i| kept.get(i));
        let hi = kept.get(g);
        let os = between(&free_o, lo.map(|a| a.0), hi.map(|a| a.0));
        let rs = between(&free_r, lo.map(|a| a.1), hi.map(|a| a.1));
        pair_gap(original, rebuild, &os, &rs, &mut out, 0);
    }
    out
}

/// The most functions on a side of a gap that [`pair_gap`] splits by size.
const MAX_GAP: usize = 20_000;
/// The fewest instructions a function needs for its count to split a gap: small functions' counts
/// match by chance.
const MIN_SIZE_ANCHOR: u32 = 8;
/// How many times a gap is split inside a split.
const MAX_SPLITS: u32 = 8;

/// Pair one gap between anchors: in address order when both sides have as many functions; else
/// split it at the functions whose instruction count (of at least [`MIN_SIZE_ANCHOR`]) is the only one of that count on both sides
/// (those that keep their order), pair them, and pair each smaller gap between them the same way.
/// A gap that can't be split stays unpaired.
fn pair_gap(original: &Program, rebuild: &Program, os: &[u64], rs: &[u64], out: &mut Vec<(u64, u64)>, depth: u32) {
    if os.is_empty() || rs.is_empty() {
        return;
    }
    if os.len() == rs.len() {
        out.extend(os.iter().copied().zip(rs.iter().copied()));
        return;
    }
    if os.len() > MAX_GAP || rs.len() > MAX_GAP || depth >= MAX_SPLITS {
        return;
    }
    let sizes = |p: &Program, side: &[u64]| -> Vec<u32> { side.iter().map(|e| p.functions.get(e).map_or(0, |f| f.insn_count)).collect() };
    let (so, sr) = (sizes(original, os), sizes(rebuild, rs));
    let count = |v: &[u32]| {
        let mut m: BTreeMap<u32, usize> = BTreeMap::new();
        for s in v {
            *m.entry(*s).or_default() += 1;
        }
        m
    };
    let (co, cr) = (count(&so), count(&sr));
    let unique = |s: u32| s >= MIN_SIZE_ANCHOR && co.get(&s) == Some(&1) && cr.get(&s) == Some(&1);
    // (index in os, index in rs) of each unique size, in the original's order.
    let candidates: Vec<(usize, usize)> =
        so.iter().enumerate().filter(|(_, s)| unique(**s)).filter_map(|(i, s)| sr.iter().position(|x| x == s).map(|j| (i, j))).collect();
    // The longest run whose rebuild indexes rise too.
    let mut tails: Vec<usize> = Vec::new();
    let mut prev: Vec<Option<usize>> = vec![None; candidates.len()];
    for (k, &(_, j)) in candidates.iter().enumerate() {
        let at = tails.partition_point(|&t| candidates.get(t).is_some_and(|c| c.1 < j));
        if let Some(p) = prev.get_mut(k) {
            *p = at.checked_sub(1).and_then(|p| tails.get(p).copied());
        }
        if at == tails.len() {
            tails.push(k);
        } else if let Some(t) = tails.get_mut(at) {
            *t = k;
        }
    }
    let mut kept = Vec::with_capacity(tails.len());
    let mut at = tails.last().copied();
    while let Some(k) = at {
        if let Some(c) = candidates.get(k) {
            kept.push(*c);
        }
        at = prev.get(k).copied().flatten();
    }
    if kept.is_empty() {
        return;
    }
    kept.reverse();
    let (mut from_o, mut from_r) = (0, 0);
    for &(i, j) in &kept {
        pair_gap(original, rebuild, os.get(from_o..i).unwrap_or(&[]), rs.get(from_r..j).unwrap_or(&[]), out, depth + 1);
        if let (Some(o), Some(r)) = (os.get(i), rs.get(j)) {
            out.push((*o, *r));
        }
        (from_o, from_r) = (i + 1, j + 1);
    }
    pair_gap(original, rebuild, os.get(from_o..).unwrap_or(&[]), rs.get(from_r..).unwrap_or(&[]), out, depth + 1);
}

fn percent(matched: u64, out_of: u64) -> f64 {
    if out_of == 0 { 100.0 } else { (matched as f64 * 1000.0 / out_of as f64).floor() / 10.0 }
}

/// Compare a rebuild with the original. With `wanted` pairs, the scope is the original's
/// functions they name; without, it's every function of the original that isn't an import
/// thunk, paired by exact name, then by `function_match`, then by place ([`PairedBy::Order`]).
/// Calls are named by the same pairing (the wanted pairs first, then names, the matcher's, and
/// places), whatever the scope.
pub fn score_programs(original: (&Image, &Program), rebuild: (&Image, &Program), wanted: &[Wanted], ctl: &dyn Control) -> Result<Score, DisasmError> {
    score_programs_moved(original, rebuild, wanted, &[], ctl)
}

/// A function that was moved, by where it was, and where it is now on each side. Both programs
/// still have it where it was too, and what kept a number for its address (`push $0x470c40`)
/// means the same function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Moved {
    pub was: u64,
    pub original: u64,
    pub rebuild: u64,
}

/// Whether a guessed pair says something else than where the moved functions are known to be. One
/// a side left where it was is there, not at the old address of the other side.
fn known_otherwise(moved: &[Moved]) -> impl Fn(u64, u64) -> bool {
    let old = || moved.iter().map(|m| (m.was, m.was));
    let original: HashMap<u64, u64> = old().chain(moved.iter().map(|m| (m.original, m.rebuild))).collect();
    let rebuild: HashMap<u64, u64> = old().chain(moved.iter().map(|m| (m.rebuild, m.original))).collect();
    move |o, r| original.get(&o).is_some_and(|x| *x != r) || rebuild.get(&r).is_some_and(|x| *x != o)
}

/// [`score_programs`] for two programs whose functions were moved from where they were.
pub fn score_programs_moved(
    original: (&Image, &Program),
    rebuild: (&Image, &Program),
    wanted: &[Wanted],
    moved: &[Moved],
    ctl: &dyn Control,
) -> Result<Score, DisasmError> {
    let mut out = Score { different_processors: original.1.mode != rebuild.1.mode, ..Score::default() };
    out.callees.mixed = (original.0.bin.kind == "relocatable") != (rebuild.0.bin.kind == "relocatable");
    let mut pairs: Vec<(u64, Option<(u64, PairedBy)>)> = Vec::new();
    let m = function_match::match_programs(original, rebuild, ctl)?;
    let mut by_left: BTreeMap<u64, (u64, PairedBy)> = m
        .pairs
        .iter()
        .map(|p| (p.left.entry, (p.right.entry, if p.method == function_match::MatchMethod::ExactName { PairedBy::ExactName } else { PairedBy::Matcher })))
        .collect();
    if original.1.mode == rebuild.1.mode {
        for (o, r) in order_pairs(original.1, rebuild.1, &by_left) {
            by_left.insert(o, (r, PairedBy::Order));
        }
    }
    if wanted.is_empty() {
        for f in original.1.functions.values().filter(|f| f.thunk_of.is_none()) {
            pairs.push((f.entry, by_left.get(&f.entry).copied()));
        }
    } else {
        let mut seen = BTreeSet::new();
        for w in wanted {
            let Some(o) = resolve(original.1, &w.original) else {
                out.unresolved.push(format!("{:?} isn't a function the original has", w.original));
                continue;
            };
            if !seen.insert(o.entry) {
                continue;
            }
            match resolve(rebuild.1, &w.rebuild) {
                Some(r) => pairs.push((o.entry, Some((r.entry, PairedBy::Given)))),
                None => {
                    out.unresolved.push(format!("{:?} isn't a function the rebuild has (is it stripped, or inlined?)", w.rebuild));
                    pairs.push((o.entry, None));
                }
            }
        }
    }
    // Given pairs first, so a map.json pairing wins over the matcher's; exact names before the
    // matcher's guesses.
    for (o, r) in &pairs {
        if let Some((r, PairedBy::Given)) = r {
            out.callees.add(*o, *r);
        }
    }
    let known_otherwise = known_otherwise(moved);
    for by in [PairedBy::ExactName, PairedBy::Matcher, PairedBy::Order] {
        for (o, (r, b)) in &by_left {
            if *b == by && !known_otherwise(*o, *r) {
                out.callees.add(*o, *r);
            }
        }
    }
    out.callees.moved(moved);
    out.callees.data_stays = !moved.is_empty();
    if out.callees.data_stays {
        let mut places: HashMap<usize, u64> = HashMap::new();
        for (at, id) in &out.callees.original {
            places.entry(*id).and_modify(|a| *a = (*a).min(*at)).or_insert(*at);
        }
        out.callees.places = places;
    }
    for (side, prog) in [(&out.callees.original, original.1), (&out.callees.rebuild, rebuild.1)] {
        for (entry, id) in side {
            if let Some(f) = prog.functions.get(entry) {
                out.callees.names.entry(f.name.clone()).or_insert(*id);
            }
        }
    }
    let total = pairs.len().max(1) as f32;
    for (i, (o, r)) in pairs.into_iter().enumerate() {
        if ctl.cancelled() {
            return Err(DisasmError::Cancelled);
        }
        if i % 256 == 0 {
            ctl.progress(i as f32 / total, "comparing instructions");
        }
        let Some(of) = original.1.functions.get(&o) else { continue };
        let row = match r.and_then(|(r, by)| rebuild.1.functions.get(&r).map(|rf| (rf, by))) {
            Some((rf, by)) if !out.different_processors => score_pair((original.0, original.1, of), (rebuild.0, rebuild.1, rf), by, &out.callees),
            paired => {
                let n = tokens(original.0, original.1, of, &out.callees, Which::Original).len();
                FunctionScore {
                    original: side(of, n),
                    rebuild: paired.map(|(rf, _)| side(rf, 0)),
                    paired_by: paired.map(|(_, by)| by),
                    matched: 0,
                    out_of: n,
                    percent: percent(0, n as u64),
                    approximate: false,
                    first_difference: None,
                    print: String::new(),
                    elsewhere: Vec::new(),
                }
            }
        };
        out.matched += row.matched as u64;
        out.out_of += row.out_of as u64;
        out.exact += usize::from(row.matched == row.out_of);
        out.functions.push(row);
    }
    out.percent = percent(out.matched, out.out_of);
    // Worst first; among equals, the biggest (most to gain) first.
    out.functions.sort_by(|a, b| a.percent.total_cmp(&b.percent).then(b.out_of.cmp(&a.out_of)).then(a.original.entry.cmp(&b.original.entry)));
    Ok(out)
}

#[cfg(test)]
mod tests {
    /// The kind of difference left is the first that applies: calls, branches, count, order, then
    /// registers, stack offsets or other operands.
    #[test]
    fn jumps_are_the_same_when_they_lead_to_the_same_place() {
        let t = |s: &str| s.split(" | ").map(str::to_string).collect::<Vec<_>>();
        let a = t("cmp a | je @5 | jmp @7 | nop | jl @0 | load | push | ret");
        // The original's `load`, a jump's target, is missing: only it is.
        let b = jumps_as_in(&a, &t("cmp a | je @5 | jmp @6 | nop | jl @0 | push | ret"));
        assert_eq!(b, t("cmp a | je @5 | jmp @7 | nop | jl @0 | push | ret"));
        assert_eq!(common_length(&a, &b).0, 7);
        // One that leads elsewhere differs, though its number is the original's.
        let b = jumps_as_in(&a, &t("cmp a | je @5 | jmp @7 | nop | nop | jl @0 | load | push | ret"));
        assert_eq!(b, t("cmp a | je @?5 | jmp @?7 | nop | nop | jl @0 | load | push | ret"));
        // Another place with as many instructions is no match, and the same is as it was.
        let other = t("cmp a | je @6 | jmp @7 | nop | jl @0 | load | push | ret");
        assert_ne!(jumps_as_in(&a, &other), a);
        assert_eq!(jumps_as_in(&a, &a), a);
        assert_eq!(jumps_as_in(&a, &[]), Vec::<String>::new());
    }

    #[test]
    fn an_array_named_at_its_field_is_told_where_it_starts() {
        let t = |s: &str| s.split(" | ").map(str::to_string).collect::<Vec<_>>();
        let code = |at: &str| t(&format!("push edi | mov eax,{at} | mov dl,[eax+0x0]/1 | ret"));
        let said = |a: &str, b: &str| wall(&code(a), &code(b), Some(Mode::X32)).unwrap();
        assert!(said("0x10124330", "0x10124340").contains("starts at 0x10124320"));
        assert_eq!(array_start(&code("0x10124330"), &code("0x10124340")), Some((0x1012_4330, 0x1012_4320)));
        assert_eq!(array_start(&code("0x10124330"), &code("0x10124330")), None);
        // Another global, or a value, isn't that.
        assert!(!said("0x10124330", "0x10138000").contains("starts at"));
        assert!(!said("0x20", "0x30").contains("starts at"));
    }

    #[test]
    fn the_kind_of_difference_left_is_named() {
        let t = |s: &str| s.split(" | ").map(String::from).collect::<Vec<_>>();
        let kind = |a: &str, b: &str| wall(&t(a), &t(b), Some(Mode::X32)).map(|w| w.split(':').next().unwrap_or("").to_string());
        let base = "push ebp | mov ebp,esp | mov eax,[ebp+0x8]/4 | mov ecx,[ebp-0x4]/4 | add eax,ecx | jne @7 | call fn#1 | ret ";
        assert_eq!(kind(base, base), None);
        assert_eq!(
            kind(base, "push ebp | mov ebp,esp | mov edx,[ebp+0x8]/4 | mov ecx,[ebp-0x4]/4 | add edx,ecx | jne @7 | call fn#1 | ret ").as_deref(),
            Some("registers")
        );
        assert_eq!(
            kind(base, "push ebp | mov ebp,esp | mov eax,[ebp+0x8]/4 | mov ecx,[ebp-0x8]/4 | add eax,ecx | jne @7 | call fn#1 | ret ").as_deref(),
            Some("stack")
        );
        assert_eq!(
            kind(base, "push ebp | mov ebp,esp | mov eax,[addr]/4 | mov ecx,[ebp-0x4]/4 | add eax,ecx | jne @7 | call fn#1 | ret ").as_deref(),
            Some("operands")
        );
        assert_eq!(
            kind(base, "push ebp | mov ebp,esp | mov ecx,[ebp-0x4]/4 | mov eax,[ebp+0x8]/4 | add eax,ecx | jne @7 | call fn#1 | ret ").as_deref(),
            Some("order")
        );
        assert_eq!(kind(base, "push ebp | mov ebp,esp | mov eax,[ebp+0x8]/4 | add eax,ecx | jne @6 | call fn#1 | ret ").as_deref(), Some("instructions"));
        assert_eq!(
            kind(base, "push ebp | mov ebp,esp | mov eax,[ebp+0x8]/4 | mov ecx,[ebp-0x4]/4 | add eax,ecx | call fn#1 | ret ").as_deref(),
            Some("branches")
        );
        assert_eq!(
            kind(base, "push ebp | mov ebp,esp | mov eax,[ebp+0x8]/4 | mov ecx,[ebp-0x4]/4 | add eax,ecx | jne @7 | call fn#2 | ret ").as_deref(),
            Some("calls")
        );
        // A field of another type: alone it is the kind, beside another difference it is said too.
        let narrow = base.replace("mov eax,[ebp+0x8]/4", "movsx eax,[ebp+0x8]/1");
        assert_eq!(kind(&narrow, base).as_deref(), Some("width"));
        let more = wall(&t(&narrow), &t(&base.replace(" | call fn#1", " | nop  | call fn#1")), Some(Mode::X32)).unwrap();
        assert!(more.starts_with("instructions:") && more.contains("1 byte, sign-extended"), "{more}");
        assert_eq!(wall(&t(&narrow), &t(base), None).map(|w| w.starts_with("width")), Some(false), "no processor, no widths");
    }

    /// The differences after the first are found where the two sides are back in step, each with
    /// the original's place.
    #[test]
    fn later_differences_are_found_past_the_first() {
        let t = |s: &str| s.split(' ').map(String::from).collect::<Vec<_>>();
        let a = t("p1 p2 a b c d e f X g h i j k Y l m n");
        let b = t("q1 a b c d e f g h i j k Z Z l m n");
        let d = first_difference(&a, &b, None).expect("a difference");
        assert_eq!(d.index, 0);
        let at: Vec<usize> = d.later.iter().map(|l| l.index).collect();
        assert_eq!(at.len(), 2, "{at:?}");
        assert!(at[0] > d.index && at[1] > at[0], "{at:?}");
        assert!(d.later[0].original.iter().any(|x| x == "X"));
        assert!(d.later[1].original.iter().any(|x| x == "Y") && d.later[1].rebuild.iter().any(|x| x == "Z"));
        assert!(first_difference(&a, &a, None).is_none());
    }

    use super::*;
    use craft_anything_disasm::{Limits, NoControl};
    use craft_anything_testkit as tk;
    use std::sync::Arc;

    fn analyze(funcs: &[(&str, Vec<u8>)]) -> (Image, Program) {
        let bytes: Arc<[u8]> = tk::program_facts::elf_with_functions(funcs).into();
        let img = Image::parse(bytes).expect("image");
        let prog = Program::analyze(&img, &Limits::default(), &NoControl).expect("program");
        (img, prog)
    }

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_string()).collect()
    }

    // push rbp; mov rbp,rsp; mov eax,1; add eax,2; pop rbp; ret
    fn add_one_two() -> Vec<u8> {
        vec![0x55, 0x48, 0x89, 0xe5, 0xb8, 1, 0, 0, 0, 0x83, 0xc0, 0x02, 0x5d, 0xc3]
    }

    #[test]
    fn the_common_part_counts_insertions_and_deletions() {
        assert_eq!(common_length(&s(&["a", "b", "c"]), &s(&["a", "b", "c"])), (3, true));
        assert_eq!(common_length(&s(&["a", "b", "c", "d"]), &s(&["a", "x", "c", "d"])), (3, true));
        assert_eq!(common_length(&s(&["a", "b", "c"]), &s(&["a", "c"])), (2, true));
        assert_eq!(common_length(&s(&["a", "b"]), &s(&["c", "d"])), (0, true));
        assert_eq!(common_length(&s(&[]), &s(&["a"])), (0, true));
        assert_eq!(common_length(&s(&["x", "a", "b", "c"]), &s(&["a", "b", "c", "y"])), (3, true));
    }

    #[test]
    fn a_long_function_with_many_differences_is_still_diffed_exactly() {
        // 6000 differences: past the floor, but small enough to finish.
        let a: Vec<String> = (0..6000).map(|i| format!("t{i}")).collect();
        let b: Vec<String> = (0..6000).map(|i| if i % 2 == 0 { "y".into() } else { format!("t{i}") }).collect();
        assert_eq!(common_length(&a, &b), (3000, true));
    }

    #[test]
    fn identical_code_at_other_addresses_matches_fully() {
        // The same call to the same callee, with the callees moved: the call's offset differs.
        let (oi, op) = analyze(&caller_and_two(1, 0, false));
        let (ri, rp) = analyze(&caller_and_two(1, 32, false));
        let score = score_programs((&oi, &op), (&ri, &rp), &[Wanted { original: "caller".into(), rebuild: "caller".into() }], &NoControl).expect("score");
        assert_eq!(score.functions.len(), 1);
        let f = &score.functions[0];
        assert_eq!((f.matched, f.out_of), (f.original.insns, f.original.insns), "{f:?}");
        assert_eq!(score.percent, 100.0);
        assert_eq!(score.exact, 1);
        assert!(f.first_difference.is_none());
    }

    // A caller that calls (or, with `tail`, jumps to) `one` (target 1) or `two` (target 2), two
    // callees with different bodies, and `pad` bytes of unnamed filler before them to move them.
    fn caller_and_two(target: usize, pad: usize, tail: bool) -> Vec<(&'static str, Vec<u8>)> {
        let body = |third: u8| {
            let mut f = add_one_two();
            f[11] = third;
            f
        };
        let mut funcs: Vec<(&'static str, Vec<u8>)> = vec![("caller", vec![0; 11])];
        if pad > 0 {
            funcs.push(("", vec![0xcc; pad]));
        }
        funcs.push(("one", body(1)));
        funcs.push(("two", body(2)));
        let offsets = tk::program_facts::layout(funcs.iter().map(|f| f.1.len()));
        let to = offsets[funcs.len() - 3 + target] as i32;
        let mut c = vec![0x55, 0x48, 0x89, 0xe5, if tail { 0xe9 } else { 0xe8 }];
        c.extend_from_slice(&(to - 9).to_le_bytes());
        c.extend_from_slice(&[0x5d, 0xc3]);
        funcs[0].1 = c;
        funcs
    }

    #[test]
    fn code_after_a_call_one_side_knows_never_returns_is_still_compared() {
        // The same bytes; only the callee's name differs, and `exit` is known never to return, so
        // analysis of the rebuild leaves the caller's `pop rbp; ret` out.
        let named = |callee: &'static str| {
            let mut funcs = caller_and_two(1, 0, false);
            funcs[1].0 = callee;
            funcs
        };
        let f = caller_score(&named("one"), &named("exit"));
        assert_eq!(f.original.insns, f.rebuild.as_ref().map_or(0, |r| r.insns), "{f:?}");
        assert_eq!(f.matched, f.out_of, "{f:?}");
    }

    fn caller_score(original: &[(&str, Vec<u8>)], rebuild: &[(&str, Vec<u8>)]) -> FunctionScore {
        let (oi, op) = analyze(original);
        let (ri, rp) = analyze(rebuild);
        let score = score_programs((&oi, &op), (&ri, &rp), &[Wanted { original: "caller".into(), rebuild: "caller".into() }], &NoControl).expect("score");
        score.functions.into_iter().find(|f| f.original.name == "caller").expect("caller")
    }

    #[test]
    fn a_call_to_another_paired_function_is_a_difference() {
        let f = caller_score(&caller_and_two(1, 0, false), &caller_and_two(2, 0, false));
        assert_eq!(f.matched + 1, f.out_of, "{f:?}");
        let d = f.first_difference.as_ref().expect("difference");
        assert_eq!(d.index, 2);
        assert!(d.original.iter().chain(&d.rebuild).all(|t| !t.contains("far")), "{d:?}");
    }

    #[test]
    fn a_tail_jump_to_a_paired_function_counts_like_a_call() {
        let same = caller_score(&caller_and_two(2, 0, true), &caller_and_two(2, 8, true));
        assert_eq!(same.matched, same.out_of, "{:?}", same.first_difference);
        let other = caller_score(&caller_and_two(2, 0, true), &caller_and_two(1, 0, true));
        assert!(other.matched < other.out_of, "{other:?}");
    }

    #[test]
    fn the_same_instructions_reading_other_data_are_told_apart() {
        // mov eax, [rip+d]; ret, reading so far into data with two numbers and a text twice.
        let program = |at: i32| {
            let code = |to: i32| [vec![0x8b, 0x05], to.to_le_bytes().to_vec(), vec![0xc3]].concat();
            let data = [&1u32.to_le_bytes()[..], &2u32.to_le_bytes(), b"hello\0\0\0hello\0"].concat();
            let start = tk::program_facts::elf_with_data(&[("f", code(0))], &data).1;
            let (bytes, _) = tk::program_facts::elf_with_data(&[("f", code(start as i32 + at - 0x1006))], &data);
            let img = Image::parse(Arc::<[u8]>::from(bytes)).expect("image");
            let prog = Program::analyze(&img, &Limits::default(), &NoControl).expect("program");
            (img, prog)
        };
        let of = |a: i32, b: i32| {
            let ((oi, op), (ri, rp)) = (program(a), program(b));
            let moved = [Moved { was: 0x1000, original: 0x1000, rebuild: 0x1000 }];
            let s = score_programs_moved((&oi, &op), (&ri, &rp), &[Wanted { original: "f".into(), rebuild: "f".into() }], &moved, &NoControl).expect("score");
            s.functions[0].clone()
        };
        let (same, other) = (of(0, 0), of(0, 4));
        assert_eq!((same.matched, other.matched), (2, 2), "the instructions alone don't show it");
        assert!(same.elsewhere.is_empty() && other.elsewhere.len() == 1, "{other:?}");
        assert_ne!(same.print, other.print);
        assert!(of(8, 16).elsewhere.is_empty(), "another copy of the same text is the same text");
        // How many functions were paired before says nothing of what is called.
        let mut c = Callees::default();
        c.add(0x5000, 0x6000);
        c.places = [(0, 0x5000)].into();
        let mut d = Callees::default();
        d.add(0x4000, 0x4000);
        d.add(0x5000, 0x6000);
        d.places = [(0, 0x4000), (1, 0x5000)].into();
        assert_eq!(c.placed("call fn#0"), d.placed("call fn#1"));
    }

    #[test]
    fn a_moved_functions_old_address_means_the_function() {
        let mut c = Callees::default();
        // Where it was is paired with something else by the matcher.
        c.add(0x1000, 0x1000);
        c.add(0x5000, 0x6000);
        c.add(0x5100, 0x6200);
        c.add(0x5200, 0x6100);
        c.moved(&[Moved { was: 0x1000, original: 0x5000, rebuild: 0x6000 }, Moved { was: 0x1100, original: 0x5100, rebuild: 0x6100 }]);
        assert_eq!(c.original[&0x1000], c.rebuild[&0x6000]);
        assert_eq!(c.rebuild[&0x1000], c.original[&0x5000]);
        assert_eq!(c.original[&0x5100], c.rebuild[&0x6100], "where it went is known, whatever was paired");
        assert_ne!(c.original[&0x5200], c.rebuild[&0x6100]);
        // Only its old address is known, as when nothing calls it and its address is taken.
        c.add(0x1300, 0x1300);
        c.moved(&[Moved { was: 0x1200, original: 0x5300, rebuild: 0x6300 }, Moved { was: 0x1300, original: 0x5400, rebuild: 0x6400 }]);
        assert_eq!(c.original[&0x1300], c.rebuild[&0x6400]);
        assert!(!c.original.contains_key(&0x1200), "what neither side paired stays a place");
    }

    /// Exception handlers are alike, and the matcher takes one for another.
    #[test]
    fn a_guess_against_where_a_function_is_known_to_be_is_dropped() {
        let otherwise = known_otherwise(&[
            Moved { was: 0x1000, original: 0x5000, rebuild: 0x6000 },
            Moved { was: 0x1100, original: 0x5100, rebuild: 0x6100 },
            Moved { was: 0x1200, original: 0x1200, rebuild: 0x6200 },
        ]);
        assert!(!otherwise(0x5000, 0x6000) && !otherwise(0x1000, 0x1000), "what is known");
        assert!(otherwise(0x5000, 0x6100) && otherwise(0x1000, 0x1100) && otherwise(0x9000, 0x6000));
        assert!(!otherwise(0x9000, 0x9100), "nothing is known of either");
        assert!(!otherwise(0x1200, 0x6200), "one the original's side still has where it was");
    }

    #[test]
    fn a_call_to_an_unpaired_function_is_far_on_both_sides() {
        // The callee is renamed and its body changed, and a new function joins it before `two`, so
        // neither names, bytes nor place pair it: the call stays `far`.
        let original = caller_and_two(1, 0, false);
        let mut rebuild = caller_and_two(1, 0, false);
        rebuild[1] = ("renamed", vec![0x31, 0xc0, 0x48, 0xff, 0xc0, 0x48, 0xff, 0xc0, 0x48, 0xff, 0xc0, 0x90, 0xc3]);
        rebuild.insert(2, ("added", vec![0x31, 0xc0, 0xff, 0xc0, 0x90, 0x90, 0xc3]));
        let (oi, op) = analyze(&original);
        let (ri, rp) = analyze(&rebuild);
        let score = score_programs((&oi, &op), (&ri, &rp), &[Wanted { original: "caller".into(), rebuild: "caller".into() }], &NoControl).expect("score");
        let renamed = rp.function_by_name("renamed").expect("renamed").entry;
        assert!(!score.callees.rebuild.contains_key(&renamed), "the matcher paired it: {:?}", score.callees);
        let caller = rp.function_by_name("caller").expect("caller");
        assert!(tokens(&ri, &rp, caller, &score.callees, Which::Rebuild).iter().any(|t| t == "call far"));
        // `one` has no partner either, so the original's call is `far` too, and they match.
        let ocaller = op.function_by_name("caller").expect("caller");
        assert!(tokens(&oi, &op, ocaller, &score.callees, Which::Original).iter().any(|t| t == "call far"));
        let f = score.functions.iter().find(|f| f.original.name == "caller").expect("caller");
        assert_eq!(f.matched, f.out_of, "{:?}", f.first_difference);
    }

    #[test]
    fn a_given_pair_names_the_callee_over_the_names() {
        // map.json says the rebuild's `two` is the original's `one`: a call to `two` matches.
        let (oi, op) = analyze(&caller_and_two(1, 0, false));
        let (ri, rp) = analyze(&caller_and_two(2, 0, false));
        let wanted = [Wanted { original: "caller".into(), rebuild: "caller".into() }, Wanted { original: "one".into(), rebuild: "two".into() }];
        let score = score_programs((&oi, &op), (&ri, &rp), &wanted, &NoControl).expect("score");
        let f = score.functions.iter().find(|f| f.original.name == "caller").expect("caller");
        assert_eq!(f.matched, f.out_of, "{:?}", f.first_difference);
    }

    // `a` calls `n` unnamed copies of `mov eax,1; ret`, which lie between `a` and `b`.
    fn unnamed_copies(n: usize) -> Vec<(&'static str, Vec<u8>)> {
        let mut funcs: Vec<(&'static str, Vec<u8>)> = vec![("a", vec![0; 5 * n + 1])];
        funcs.extend((0..n).map(|_| ("", vec![0xb8, 1, 0, 0, 0, 0xc3])));
        funcs.push(("b", add_one_two()));
        let offsets = tk::program_facts::layout(funcs.iter().map(|f| f.1.len()));
        let mut a = Vec::new();
        for i in 0..n {
            a.push(0xe8);
            a.extend_from_slice(&(offsets[1 + i] as i32 - (5 * i as i32 + 5)).to_le_bytes());
        }
        a.push(0xc3);
        funcs[0].1 = a;
        funcs
    }

    #[test]
    fn identical_unnamed_functions_pair_by_their_place() {
        // Neither a name nor the bytes tell the copies apart; their place between `a` and `b` does.
        let (i, p) = analyze(&unnamed_copies(2));
        let score = score_programs((&i, &p), (&i, &p), &[], &NoControl).expect("score");
        assert!(score.functions.iter().any(|f| f.paired_by == Some(PairedBy::Order)), "{:?}", score.functions);
        assert!(score.functions.iter().all(|f| f.rebuild.is_some()), "{:?}", score.functions);
        assert_eq!(score.percent, 100.0);
    }

    #[test]
    fn a_gap_with_more_functions_on_one_side_isnt_paired_by_place() {
        let (oi, op) = analyze(&unnamed_copies(2));
        let (ri, rp) = analyze(&unnamed_copies(3));
        let score = score_programs((&oi, &op), (&ri, &rp), &[], &NoControl).expect("score");
        assert!(score.functions.iter().all(|f| f.paired_by != Some(PairedBy::Order)), "{:?}", score.functions);
    }

    /// `a` calls unnamed functions of these many `inc eax` (then `mov eax,k; ret`), which lie
    /// between `a` and `b`.
    fn unnamed_sized(sizes: &[(usize, u8)]) -> Vec<(&'static str, Vec<u8>)> {
        let mut funcs: Vec<(&'static str, Vec<u8>)> = vec![("a", vec![0; 5 * sizes.len() + 1])];
        funcs.extend(sizes.iter().map(|&(n, k)| {
            let mut v = [0xff, 0xc0].repeat(n);
            v.extend_from_slice(&[0xb8, k, 0, 0, 0, 0xc3]);
            ("", v)
        }));
        funcs.push(("b", add_one_two()));
        let offsets = tk::program_facts::layout(funcs.iter().map(|f| f.1.len()));
        let mut a = Vec::new();
        for i in 0..sizes.len() {
            a.push(0xe8);
            a.extend_from_slice(&(offsets[1 + i] as i32 - (5 * i as i32 + 5)).to_le_bytes());
        }
        a.push(0xc3);
        funcs[0].1 = a;
        funcs
    }

    /// A gap with an extra function on one side still pairs the functions whose sizes are each
    /// the only one of that size on both sides, in order, and then the equal runs between them;
    /// the extra one stays unpaired. (An unnamed original against a rebuild named by its PDB
    /// paired none of a gap like this.)
    #[test]
    fn a_gap_with_an_extra_function_pairs_the_rest_by_their_sizes() {
        let (oi, op) = analyze(&unnamed_sized(&[(8, 1), (10, 1), (12, 1)]));
        let (ri, rp) = analyze(&unnamed_sized(&[(8, 2), (15, 2), (10, 2), (12, 2)]));
        let score = score_programs((&oi, &op), (&ri, &rp), &[], &NoControl).expect("score");
        let by_order: Vec<usize> = score.functions.iter().filter(|f| f.paired_by == Some(PairedBy::Order)).map(|f| f.original.insns).collect();
        assert_eq!(by_order.len(), 3, "{:?}", score.functions);
        for f in score.functions.iter().filter(|f| f.paired_by == Some(PairedBy::Order)) {
            assert_eq!(f.rebuild.as_ref().map(|r| r.insns), Some(f.original.insns), "{f:?}");
        }
    }

    #[test]
    fn a_different_register_or_constant_is_a_difference() {
        let mut other = add_one_two();
        other[11] = 0x03; // add eax,3
        let (oi, op) = analyze(&[("f", add_one_two())]);
        let (ri, rp) = analyze(&[("f", other)]);
        let score = score_programs((&oi, &op), (&ri, &rp), &[], &NoControl).expect("score");
        let f = score.functions.iter().find(|f| f.original.name == "f").expect("f");
        assert_eq!(f.paired_by, Some(PairedBy::ExactName));
        assert_eq!((f.matched, f.out_of), (5, 6));
        assert_eq!(f.percent, 83.3);
        let d = f.first_difference.as_ref().expect("difference");
        assert_eq!(d.index, 3);
        assert_ne!(d.original.get(1), d.rebuild.get(1));
    }

    // imul eax,eax,imm32; ret
    fn imul_by(k: u32) -> Vec<u8> {
        let mut v = vec![0x69, 0xc0];
        v.extend_from_slice(&k.to_le_bytes());
        v.push(0xc3);
        v
    }

    #[test]
    fn a_large_constant_that_changed_is_a_difference_and_an_address_that_moved_is_not() {
        // A hash's multiplier is no address in the program, so a changed one isn't masked.
        let (oi, op) = analyze(&[("f", imul_by(0x0100_0193))]);
        let (ri, rp) = analyze(&[("f", imul_by(0x0100_0195))]);
        let score = score_programs((&oi, &op), (&ri, &rp), &[], &NoControl).expect("score");
        let f = score.functions.iter().find(|f| f.original.name == "f").expect("f");
        assert!(f.matched < f.out_of, "{f:?}");
        assert_eq!(f.first_difference.as_ref().map(|d| d.index), Some(0));
        // `mov eax,<g's address>` where g moved between the builds still matches.
        let mov_addr = |a: u32| {
            let mut v = vec![0xb8];
            v.extend_from_slice(&a.to_le_bytes());
            v.push(0xc3);
            v
        };
        let layout = |pad: usize, a: u32| vec![("p", vec![0xc3; pad + 1]), ("f", mov_addr(a)), ("g", add_one_two())];
        let at = |pad: usize| {
            let (_, p) = analyze(&layout(pad, 0));
            let g = p.functions.values().find(|f| f.name == "g").map(|f| f.entry).expect("g");
            u32::try_from(g).expect("32-bit address")
        };
        let (oi, op) = analyze(&layout(0, at(0)));
        let (ri, rp) = analyze(&layout(16, at(16)));
        assert_ne!(at(0), at(16));
        let score = score_programs((&oi, &op), (&ri, &rp), &[Wanted { original: "f".into(), rebuild: "f".into() }], &NoControl).expect("score");
        let f = &score.functions[0];
        assert_eq!(f.matched, f.out_of, "{f:?}");
        // A table read through a register, `movzx eax,byte [rax+<g's address>]`, likewise.
        let table = |a: u32| {
            let mut v = vec![0x0f, 0xb6, 0x80];
            v.extend_from_slice(&a.to_le_bytes());
            v.push(0xc3);
            v
        };
        // Small displacements are frame and structure offsets, so the table sits above 64 KiB.
        let layout = |pad: usize, a: u32| {
            let mut p = vec![0xc3];
            p.resize(0x1_0000 + pad, 0xcc);
            vec![("p", p), ("f", table(a)), ("g", add_one_two())]
        };
        let at = |pad: usize| {
            let (_, p) = analyze(&layout(pad, 0));
            let g = p.functions.values().find(|f| f.name == "g").map(|f| f.entry).expect("g");
            u32::try_from(g).expect("32-bit address")
        };
        assert!(at(0) >= 0x1_0000);
        let (oi, op) = analyze(&layout(0, at(0)));
        let (ri, rp) = analyze(&layout(16, at(16)));
        let score = score_programs((&oi, &op), (&ri, &rp), &[Wanted { original: "f".into(), rebuild: "f".into() }], &NoControl).expect("score");
        let f = &score.functions[0];
        assert_eq!(f.matched, f.out_of, "{f:?}");
    }

    #[test]
    fn an_extra_instruction_counts_against_the_rebuild() {
        let mut longer = add_one_two();
        longer.insert(12, 0x90); // nop before pop rbp
        let (oi, op) = analyze(&[("f", add_one_two())]);
        let (ri, rp) = analyze(&[("f", longer)]);
        let score = score_programs((&oi, &op), (&ri, &rp), &[Wanted { original: "f".into(), rebuild: "f".into() }], &NoControl).expect("score");
        let f = &score.functions[0];
        assert_eq!((f.matched, f.out_of), (6, 7));
    }

    #[test]
    fn a_branch_inside_the_function_is_compared_by_where_it_lands() {
        // test edi,edi; je +N; mov eax,1; ret; (target:) xor eax,eax; ret
        // The rebuild uses a long je (6 bytes): same instructions, other offsets.
        let short = vec![0x85, 0xff, 0x74, 0x06, 0xb8, 1, 0, 0, 0, 0xc3, 0x31, 0xc0, 0xc3];
        let long = vec![0x85, 0xff, 0x0f, 0x84, 0x06, 0, 0, 0, 0xb8, 1, 0, 0, 0, 0xc3, 0x31, 0xc0, 0xc3];
        let (oi, op) = analyze(&[("f", short)]);
        let (ri, rp) = analyze(&[("f", long)]);
        let score = score_programs((&oi, &op), (&ri, &rp), &[Wanted { original: "f".into(), rebuild: "f".into() }], &NoControl).expect("score");
        let f = &score.functions[0];
        assert_eq!(f.matched, f.out_of, "{:?}", f.first_difference);
        assert_eq!(f.out_of, 6);
    }

    #[test]
    fn a_missing_function_counts_zero_and_unknown_names_are_reported() {
        let (oi, op) = analyze(&[("f", add_one_two()), ("g", add_one_two())]);
        let (ri, rp) = analyze(&[("f", add_one_two())]);
        let wanted = [
            Wanted { original: "f".into(), rebuild: "f".into() },
            Wanted { original: "g".into(), rebuild: "g".into() },
            Wanted { original: "0xdead0".into(), rebuild: "f".into() },
        ];
        let score = score_programs((&oi, &op), (&ri, &rp), &wanted, &NoControl).expect("score");
        assert_eq!(score.functions.len(), 2);
        assert_eq!(score.functions[0].original.name, "g");
        assert_eq!(score.functions[0].matched, 0);
        assert_eq!((score.matched, score.out_of), (6, 12));
        assert_eq!(score.percent, 50.0);
        assert_eq!(score.unresolved.len(), 2, "{:?}", score.unresolved);
    }

    #[test]
    fn functions_are_found_by_address_too() {
        let (_, op) = analyze(&[("f", add_one_two())]);
        let entry = op.function_by_name("f").expect("f").entry;
        for w in [format!("{entry:#x}"), format!("FUN_{entry:08x}"), format!("{entry:x}")] {
            assert_eq!(resolve(&op, &w).map(|f| f.entry), Some(entry), "{w}");
        }
        assert!(resolve(&op, "nothing").is_none());
        // x86 has no Thumb bit: an odd address isn't the function before it.
        assert!(resolve(&op, &format!("{:#x}", entry + 1)).is_none());
    }

    /// A Thumb function given as a pointer to it, its low bit set (as a ROM's split names it),
    /// is that function.
    #[test]
    fn a_thumb_function_is_found_by_its_address_with_the_thumb_bit() {
        let mut rom = vec![0u8; 0x100];
        rom[0x40..0x46].copy_from_slice(&[0x10, 0xb5, 0x01, 0x20, 0x10, 0xbd]);
        let img = Image::raw_as(Arc::from(rom), craft_anything_disasm::Mode::T32, 0x0800_0000);
        let mut img = img;
        img.bin.entry = Some(0x0800_0040);
        let p = Program::analyze(&img, &Limits::default(), &NoControl).unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(resolve(&p, "0x8000041").map(|f| f.entry), Some(0x0800_0040));
    }

    #[test]
    fn a_name_without_its_namespace_finds_the_one_function_it_ends() {
        let mut other = add_one_two();
        other[11] = 0x03;
        let (_, op) =
            analyze(&[("TglImpl::RendererImpl::CreateView", add_one_two()), ("TglImpl::ViewImpl::Add", other.clone()), ("Other::ViewImpl::Add", other)]);
        let full = op.function_by_name("TglImpl::RendererImpl::CreateView").expect("full").entry;
        assert_eq!(resolve(&op, "RendererImpl::CreateView").map(|f| f.entry), Some(full));
        // Only after `::`, and not when two names end so.
        assert!(resolve(&op, "Impl::CreateView").is_none());
        assert!(resolve(&op, "ViewImpl::Add").is_none());
    }

    /// An object names its functions as the compiler decorated them, the linked program's
    /// debug information plainly: the plain name finds the decorated one.
    #[test]
    fn a_plain_name_finds_its_decorated_function() {
        let mut other = add_one_two();
        other[11] = 0x03;
        let (_, op) = analyze(&[("_adler32", add_one_two()), ("?OmniError@@YAXPBDH@Z", other.clone()), ("?Tick@MxPresenter@@UAEJXZ", other)]);
        let at = |n: &str| op.function_by_name(n).expect(n).entry;
        assert_eq!(resolve(&op, "adler32").map(|f| f.entry), Some(at("_adler32")));
        assert_eq!(resolve(&op, "OmniError").map(|f| f.entry), Some(at("?OmniError@@YAXPBDH@Z")));
        assert_eq!(resolve(&op, "MxPresenter::Tick").map(|f| f.entry), Some(at("?Tick@MxPresenter@@UAEJXZ")));
        assert_eq!(resolve(&op, "Tick").map(|f| f.entry), Some(at("?Tick@MxPresenter@@UAEJXZ")));
        assert_eq!(plain_name("_f@12").as_deref(), Some("f"));
        assert_eq!(plain_name("@f@8").as_deref(), Some("f"));
        assert_eq!(plain_name("??0Mx@@QAE@XZ"), None, "a constructor isn't taken apart");
        // Itanium (GCC, Clang) and Borland C++ names, by their qualified names.
        assert_eq!(plain_name("_ZN2Mx9Presenter4TickEv").as_deref(), Some("Mx::Presenter::Tick"));
        assert_eq!(plain_name("_Z7adler32jPKhj").as_deref(), Some("adler32"));
        assert_eq!(plain_name("__ZNK1C3getEv").as_deref(), Some("C::get"));
        assert_eq!(plain_name("_ZN1CC2Ev"), None, "a constructor isn't taken apart");
        assert_eq!(plain_name("_ZN1C3getIiEEvv"), None, "a template isn't taken apart");
        assert_eq!(plain_name("@Mx@Presenter@Tick$qv").as_deref(), Some("Mx::Presenter::Tick"));
        assert_eq!(plain_name("_Z").as_deref(), Some("Z"), "a C function named Z on 32-bit x86");
    }

    #[test]
    fn text_operands_lose_only_their_addresses() {
        assert_eq!(mask_text("d0,0x40812c(a5)"), "d0,addr(a5)");
        assert_eq!(mask_text("#0x10,d1"), "#0x10,d1");
        assert_eq!(mask_text("0x"), "0x");
    }

    fn object(funcs: &[(&str, Vec<u8>, Vec<tk::program_facts::ObjectReloc<'_>>)], data: &[&str]) -> (Image, Program) {
        let bytes: Arc<[u8]> = tk::program_facts::elf_object(funcs, data).into();
        let img = Image::parse(bytes).expect("image");
        let prog = Program::analyze(&img, &Limits::default(), &NoControl).expect("program");
        (img, prog)
    }

    fn score_of(a: &(Image, Program), b: &(Image, Program), name: &str) -> FunctionScore {
        let score = score_programs((&a.0, &a.1), (&b.0, &b.1), &[], &NoControl).expect("score");
        score.functions.into_iter().find(|f| f.original.name == name).unwrap_or_else(|| panic!("{name} isn't scored"))
    }

    fn call(symbol: &str) -> (Vec<u8>, Vec<tk::program_facts::ObjectReloc<'_>>) {
        // call rel32 (relocated); ret
        (vec![0xe8, 0, 0, 0, 0, 0xc3], vec![tk::program_facts::ObjectReloc { at: 1, symbol, call: true }])
    }

    /// A linked program knows a runtime function it calls only as a place (`call far`); the
    /// object it is compared with names it (`call sym:puts`). Neither can say the other is wrong,
    /// so against a linked program the name compares as the place: the same instructions match.
    #[test]
    fn an_objects_named_call_matches_a_linked_programs_call_to_an_unpaired_place() {
        let lens = [6usize, 1];
        let offs = tk::program_facts::layout(lens.iter().copied());
        let rel = (offs[1] as i32 - 5).to_le_bytes();
        let linked = analyze(&[("greet", vec![0xe8, rel[0], rel[1], rel[2], rel[3], 0xc3]), ("", vec![0xc3])]);
        let (code, relocs) = call("puts");
        let obj = object(&[("greet", code, relocs)], &[]);
        let f = score_of(&linked, &obj, "greet");
        assert_eq!((f.matched, f.out_of), (2, 2), "{f:?}");
        // Two objects still compare by name.
        let (code, relocs) = call("abort");
        let other = object(&[("greet", code, relocs)], &[]);
        let f = score_of(&obj, &other, "greet");
        assert!(f.matched < f.out_of, "{f:?}");
        // A small constant that happens to fall in the linked program (loaded low) is a number,
        // as the object shows it: `mov eax,0x1001; ret` at 0x1000.
        let constant = vec![0xb8, 0x01, 0x10, 0, 0, 0xc3];
        let linked = analyze(&[("count", constant.clone())]);
        let obj = object(&[("count", constant, vec![])], &[]);
        let f = score_of(&linked, &obj, "count");
        assert_eq!((f.matched, f.out_of), (2, 2), "{f:?}");
        // A function calling itself: a place in it on both sides, though the object names it.
        let back = (-5i32).to_le_bytes();
        let linked = analyze(&[("rec", vec![0xe8, back[0], back[1], back[2], back[3], 0xc3])]);
        let (code, relocs) = call("rec");
        let obj = object(&[("rec", code, relocs)], &[]);
        let f = score_of(&linked, &obj, "rec");
        assert_eq!((f.matched, f.out_of), (2, 2), "{f:?}");
        // `mov eax,fs:[0]; ret`: the object relocates the offset to `__except_list` (absolute 0).
        let tib = vec![0x64, 0x8b, 0x04, 0x25, 0, 0, 0, 0, 0xc3];
        let linked = analyze(&[("frame", tib.clone())]);
        let obj = object(&[("frame", tib, vec![tk::program_facts::ObjectReloc { at: 4, symbol: "__except_list", call: false }])], &[]);
        let f = score_of(&linked, &obj, "frame");
        assert_eq!((f.matched, f.out_of), (2, 2), "{f:?}");
    }

    #[test]
    fn an_object_calls_compare_by_the_symbol_they_are_relocated_to() {
        // Every call in an unlinked object is `e8 00000000`: only its relocation says where it goes.
        // The caller is at address 0 in .text, so it's only found from its symbol.
        let (code, relocs) = call("puts");
        let original = object(&[("greet", code, relocs)], &[]);
        let (code, relocs) = call("puts");
        let same = object(&[("greet", code, relocs)], &[]);
        let (code, relocs) = call("abort");
        let other = object(&[("greet", code, relocs)], &[]);
        let f = score_of(&original, &same, "greet");
        assert_eq!((f.matched, f.out_of), (2, 2), "the same call");
        let f = score_of(&original, &other, "greet");
        assert!(f.rebuild.is_some() && f.matched < f.out_of, "a call to another function differs: {f:?}");
    }

    #[test]
    fn an_object_data_reference_compares_by_name_without_the_compiler_numbering() {
        // lea rax,[rip+symbol]; ret
        let lea = |symbol| (vec![0x48, 0x8d, 0x05, 0, 0, 0, 0, 0xc3], vec![tk::program_facts::ObjectReloc { at: 3, symbol, call: false }]);
        let (code, relocs) = lea("counter$1");
        let original = object(&[("bump", code, relocs)], &["counter$1"]);
        let (code, relocs) = lea("counter$7");
        let renumbered = object(&[("bump", code, relocs)], &["counter$7"]);
        let (code, relocs) = lea("total$1");
        let other = object(&[("bump", code, relocs)], &["total$1"]);
        let f = score_of(&original, &renumbered, "bump");
        assert_eq!(f.matched, f.out_of, "a static renumbered by the compiler is the same one: {f:?}");
        let f = score_of(&original, &other, "bump");
        assert!(f.matched < f.out_of, "a reference to other data differs: {f:?}");
    }

    #[test]
    fn a_small_constant_in_an_object_isnt_masked_as_an_address() {
        // .text starts at 0 in an object, so 0x10 is inside it; only a relocation makes an address.
        let original = object(&[("ten", vec![0xb8, 0x10, 0, 0, 0, 0xc3], Vec::new())], &[]);
        let other = object(&[("ten", vec![0xb8, 0x20, 0, 0, 0, 0xc3], Vec::new())], &[]);
        let f = score_of(&original, &other, "ten");
        assert!(f.matched < f.out_of, "mov eax,0x10 isn't mov eax,0x20: {f:?}");
    }

    #[test]
    fn a_name_shared_with_a_this_adjusting_thunk_finds_the_method() {
        // MSVC names `sub ecx,4; jmp method` after the method; the thunk comes first.
        let thunk = vec![0x83, 0xe9, 0x04, 0xe9, 0x08, 0, 0, 0]; // jmp to the method at 0x1010
        let (_img, prog) = analyze(&[("Widget::Size", thunk), ("Widget::Size", add_one_two())]);
        let f = resolve(&prog, "Widget::Size").expect("resolves");
        assert!(f.insn_count > ADJUSTOR_INSNS, "{f:?}");
    }
}

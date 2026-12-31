//! How fractions are worked out: what is added to what first, and what is made a `float` on the way.
//! `a + b + c` and `a + (b + c)` give numbers that differ in their last bit, and so does a sum kept
//! in a `float` for a moment. Two functions with as many instructions alike can differ in only that.
//!
//! Each number that is stored, passed, compared or given back is written as how it was made, from
//! what was loaded, wherever that was.

use crate::{compiler::Unit, object::Compiled, raise::WIDE, split::Split};
use iced_x86::{Instruction, Mnemonic, OpKind, Register};
use std::collections::{BTreeMap, HashMap};

/// A number, as how it was made.
pub type Made = String;

const DEEP: usize = 400;

fn size(i: &Instruction) -> u32 {
    i.memory_size().size() as u32
}

/// Where in memory an instruction looks, as far as it says itself.
fn place(i: &Instruction) -> (Register, Register, u32) {
    (i.memory_base(), i.memory_index(), i.memory_displacement32())
}

/// What an operator is, and whether it's done the other way round.
fn operator(m: Mnemonic) -> Option<(char, bool)> {
    Some(match m {
        Mnemonic::Fadd | Mnemonic::Faddp | Mnemonic::Fiadd => ('+', false),
        Mnemonic::Fmul | Mnemonic::Fmulp | Mnemonic::Fimul => ('*', false),
        Mnemonic::Fsub | Mnemonic::Fsubp | Mnemonic::Fisub => ('-', false),
        Mnemonic::Fsubr | Mnemonic::Fsubrp | Mnemonic::Fisubr => ('-', true),
        Mnemonic::Fdiv | Mnemonic::Fdivp | Mnemonic::Fidiv => ('/', false),
        Mnemonic::Fdivr | Mnemonic::Fdivrp | Mnemonic::Fidivr => ('/', true),
        _ => return None,
    })
}

fn joined(op: char, a: Made, b: Made) -> Made {
    // Which of two is added to which makes no difference; which two does.
    let (a, b) = if matches!(op, '+' | '*') && b < a { (b, a) } else { (a, b) };
    if a.len() + b.len() > DEEP { format!("({op}..)") } else { format!("({a}{op}{b})") }
}

/// Every number a function's code makes from two or more others, with how often. `constant` reads a
/// number the program has at an address.
pub fn made(code: &[Instruction], constant: &dyn Fn(&Instruction) -> Option<f64>) -> BTreeMap<Made, i32> {
    made_of(code, constant, &|_| None)
}

/// [`made`] with what's loaded called by where it's from, as far as `from` says.
fn made_of(code: &[Instruction], constant: &dyn Fn(&Instruction) -> Option<f64>, from: &dyn Fn(&Instruction) -> Option<u32>) -> BTreeMap<Made, i32> {
    let mut out = BTreeMap::new();
    let mut stack: Vec<Made> = Vec::new();
    let mut held: HashMap<(Register, Register, u32), Made> = HashMap::new();
    let mut keep = |m: &Made| {
        // One operator is no order.
        if m.matches(['+', '-', '*', '/']).count() > 1 && !m.contains("..") {
            *out.entry(m.clone()).or_default() += 1;
        }
    };
    for i in code {
        let memory = (0..i.op_count()).any(|k| i.op_kind(k) == OpKind::Memory);
        let looked = |held: &HashMap<_, Made>| -> Made {
            let whole = matches!(
                i.mnemonic(),
                Mnemonic::Fild | Mnemonic::Fiadd | Mnemonic::Fisub | Mnemonic::Fisubr | Mnemonic::Fimul | Mnemonic::Fidiv | Mnemonic::Fidivr
            );
            if let Some(v) = constant(i).filter(|_| !whole) {
                return format!("{v}");
            }
            held.get(&place(i)).filter(|_| !whole).cloned().unwrap_or_else(|| {
                let at = from(i).map(|a| format!("@{a:x}")).unwrap_or_default();
                format!("{}{}{at}", if whole { 'n' } else { 'f' }, size(i))
            })
        };
        let top = |stack: &mut Vec<Made>| stack.pop().unwrap_or_else(|| "?".into());
        let nth = |r: Register| r.number();
        match i.mnemonic() {
            Mnemonic::Fld if memory => stack.push(looked(&held)),
            Mnemonic::Fld => {
                let k = nth(if i.op_count() > 1 { i.op1_register() } else { i.op0_register() });
                stack.push(stack.len().checked_sub(k + 1).and_then(|k| stack.get(k)).cloned().unwrap_or_else(|| "?".into()));
            }
            Mnemonic::Fild => stack.push(looked(&held)),
            Mnemonic::Fldz => stack.push("0".into()),
            Mnemonic::Fld1 => stack.push("1".into()),
            Mnemonic::Fxch => {
                let (n, k) = (stack.len(), i.op1_register().number().max(i.op0_register().number()));
                if k < n {
                    stack.swap(n - 1, n - 1 - k);
                }
            }
            Mnemonic::Fstp | Mnemonic::Fst if memory => {
                let v = stack.last().cloned().unwrap_or_else(|| "?".into());
                keep(&v);
                let round = if size(i) == 4 && v.contains(['+', '-', '*', '/']) { format!("float{v}") } else { v };
                held.insert(place(i), round);
                if i.mnemonic() == Mnemonic::Fstp {
                    stack.pop();
                }
            }
            Mnemonic::Fstp => {
                let k = nth(i.op0_register());
                let v = top(&mut stack);
                if k > 0
                    && let Some(at) = stack.len().checked_sub(k)
                {
                    stack[at] = v;
                }
            }
            Mnemonic::Fsqrt | Mnemonic::Fchs | Mnemonic::Fabs | Mnemonic::Fsin | Mnemonic::Fcos => {
                let v = top(&mut stack);
                stack.push(format!("{:?}[{v}]", i.mnemonic()).to_lowercase());
            }
            Mnemonic::Fcom | Mnemonic::Fcomp | Mnemonic::Fcompp | Mnemonic::Ficomp | Mnemonic::Ficom => {
                let v = stack.last().cloned().unwrap_or_default();
                keep(&v);
                let gone = match i.mnemonic() {
                    Mnemonic::Fcompp => 2,
                    Mnemonic::Fcomp | Mnemonic::Ficomp => 1,
                    _ => 0,
                };
                for _ in 0..gone {
                    if let Some(v) = stack.pop() {
                        keep(&v);
                    }
                }
            }
            m if operator(m).is_some() => {
                let Some((op, back)) = operator(m) else { continue };
                let pops = matches!(m, Mnemonic::Faddp | Mnemonic::Fmulp | Mnemonic::Fsubp | Mnemonic::Fsubrp | Mnemonic::Fdivp | Mnemonic::Fdivrp);
                if memory {
                    let (a, b) = (top(&mut stack), looked(&held));
                    stack.push(if back { joined(op, b, a) } else { joined(op, a, b) });
                    continue;
                }
                let n = stack.len();
                let (to, with) = (nth(i.op0_register()), nth(i.op1_register()));
                let (Some(to), Some(with)) = (n.checked_sub(to + 1), n.checked_sub(with + 1)) else {
                    stack.clear();
                    continue;
                };
                let (a, b) = (stack[to].clone(), stack[with].clone());
                stack[to] = if back { joined(op, b, a) } else { joined(op, a, b) };
                if pops {
                    stack.pop();
                }
            }
            _ => {
                if i.is_call_near() || i.is_call_near_indirect() {
                    // What a call gives is new, and what was there may have changed.
                    for v in &stack {
                        keep(v);
                    }
                    stack.clear();
                    held.clear();
                } else if i.is_jmp_short_or_near() || i.is_jcc_short_or_near() || i.mnemonic() == Mnemonic::Ret {
                    for v in &stack {
                        keep(v);
                    }
                    if !i.is_jcc_short_or_near() {
                        stack.clear();
                    }
                }
                // Room on the stack is found from somewhere else then.
                if i.stack_pointer_increment() != 0 || i.op0_register() == Register::ESP {
                    held.clear();
                }
            }
        }
    }
    out
}

/// The numbers a function's code makes in the original, and in what was compiled for it.
pub fn both(s: &Split, entry: u32, c: &Compiled) -> Option<(BTreeMap<Made, i32>, BTreeMap<Made, i32>)> {
    both_of(s, entry, c, None)
}

/// The same told apart by where what's added is from, `known` saying where names are. `a + a + b`
/// and `a + (a + b)` look alike otherwise. None where the two don't load from the same places: one
/// may count from somewhere else then, which is no other sum.
pub fn both_from(s: &Split, entry: u32, c: &Compiled, known: &dyn Fn(&str) -> Option<u32>) -> Option<(BTreeMap<Made, i32>, BTreeMap<Made, i32>)> {
    let (a, b) = both_of(s, entry, c, Some(known))?;
    let places = |m: &BTreeMap<Made, i32>| -> std::collections::BTreeSet<String> {
        let ends = |c: char| !c.is_ascii_hexdigit();
        m.keys().flat_map(|k| k.split('@').skip(1).map(move |x| x.split(ends).next().unwrap_or_default().to_string())).collect()
    };
    (places(&a) == places(&b)).then_some((a, b))
}

/// Where a name is.
type Known<'a> = &'a dyn Fn(&str) -> Option<u32>;

fn both_of(s: &Split, entry: u32, c: &Compiled, known: Option<Known<'_>>) -> Option<(BTreeMap<Made, i32>, BTreeMap<Made, i32>)> {
    let p = &s.program;
    let number = |b: &[u8]| match <[u8; 4]>::try_from(b) {
        Ok(b) => Some(f64::from(f32::from_le_bytes(b))),
        Err(_) => Some(f64::from_le_bytes(b.try_into().ok()?)),
    };
    let fixed = |at: u32, size: usize| p.image.section(at).filter(|s| !s.writable).and_then(|_| number(p.image.read(at, size)?));
    let theirs = |i: &Instruction| {
        let none = i.memory_base() == Register::None && i.memory_index() == Register::None;
        fixed(i.memory_displacement32(), i.memory_size().size()).filter(|_| none)
    };
    let ours = |i: &Instruction| {
        let at = (i.ip32()..i.next_ip32()).find_map(|o| c.refs.get(&o))?;
        let crate::object::Refers::Symbol { content, name, .. } = &at.0 else { return None };
        let size = i.memory_size().size();
        match content {
            Some(b) => number(b.get(..size)?),
            None => fixed(crate::score::address_in(name)?, size),
        }
    };
    // How far into something, or where in the program; nobody can say of a local.
    let far = |i: &Instruction| (!matches!(i.memory_base(), Register::ESP | Register::EBP)).then(|| i.memory_displacement32());
    let their_place = |i: &Instruction| known.and_then(|_| far(i));
    let our_place = |i: &Instruction| {
        let at = (i.ip32()..i.next_ip32()).find_map(|o| c.refs.get(&o));
        match at.map(|a| &a.0) {
            Some(crate::object::Refers::Symbol { name, add, .. }) => Some(known?(name)?.wrapping_add(*add)),
            Some(crate::object::Refers::Inside(_)) => None,
            None => known.and_then(|_| far(i)),
        }
    };
    let code: Vec<Instruction> = crate::score::compiled_tokens(c).iter().map(|t| t.text).collect();
    Some((made_of(&p.instructions(p.functions.get(&entry)?), &theirs, &their_place), made_of(&code, &ours, &our_place)))
}

/// Write again the functions whose numbers come out otherwise in their last bits than the
/// original's, where another way to write them mends that: how a number is rounded is no matter of
/// taste.
pub fn mend(s: &Split, w: &crate::Writer<'_>, drafts: &mut [(u32, String)]) -> usize {
    let some = |e: u32| {
        let f = s.program.functions.get(&e);
        f.is_some_and(|f| !made(&s.program.instructions(f), &|_| None).is_empty())
    };
    let wrong = |list: &[(u32, String)]| -> Vec<Option<usize>> {
        let units: Vec<Unit> = list.iter().map(|x| Unit { text: x.1.clone(), cpp: true }).collect();
        let of = |k: usize, r: Result<crate::object::Object, crate::compiler::Failure>| {
            let (e, o) = (list[k].0, r.ok()?);
            if s.score(e, &o).is_some_and(|n| n.exact) {
                return Some(0);
            }
            let (a, b) = both(s, e, &s.compiled(e, &o)?)?;
            let (a, b) = unlike(&a, &b);
            Some(a.len() + b.len())
        };
        s.compiler.compile_each(&units, &of)
    };
    let (places, list): (Vec<usize>, Vec<(u32, String)>) = drafts.iter().enumerate().filter(|(_, d)| some(d.0)).map(|(k, d)| (k, d.clone())).unzip();
    let mut open: Vec<(usize, u32, usize)> =
        wrong(&list).into_iter().enumerate().filter_map(|(k, n)| Some((places[k], list[k].0, n.filter(|n| *n > 0)?))).collect();
    let mut mended = 0;
    for forms in [WIDE] {
        let entries: Vec<u32> = open.iter().map(|o| o.1).collect();
        let made = w.write(&entries, forms, true);
        for ((e, text), n) in made.iter().zip(wrong(&made)) {
            let (Some(o), Some(n)) = (open.iter_mut().find(|o| o.1 == *e), n) else { continue };
            if n < o.2 {
                mended += usize::from(n == 0);
                (drafts[o.0].1, o.2) = (text.clone(), n);
            }
        }
        open.retain(|o| o.2 > 0);
    }
    mended
}

/// How two functions' numbers are made otherwise: only the first has it so, and only the second.
pub fn unlike(a: &BTreeMap<Made, i32>, b: &BTreeMap<Made, i32>) -> (Vec<Made>, Vec<Made>) {
    let only = |x: &BTreeMap<Made, i32>, y: &BTreeMap<Made, i32>| x.iter().filter(|(m, _)| !y.contains_key(*m)).map(|(m, _)| m.clone()).collect::<Vec<_>>();
    (only(a, b), only(b, a))
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced_x86::{Decoder, DecoderOptions};

    fn of(bytes: &[u8]) -> BTreeMap<Made, i32> {
        made(&Decoder::with_ip(32, bytes, 0, DecoderOptions::NONE).into_iter().collect::<Vec<_>>(), &|_| None)
    }

    #[test]
    fn the_same_number_twice_and_another_have_an_order_too() {
        // fld [ecx]; fadd [ecx]; fadd [ecx+4]; fstp [edx], and the second with the last two first
        let of = |b: &[u8]| {
            let code: Vec<_> = Decoder::with_ip(32, b, 0, DecoderOptions::NONE).into_iter().collect();
            made_of(&code, &|_| None, &|i| Some(i.memory_displacement32()))
        };
        let (a, b) = unlike(&of(&[0xd9, 0x01, 0xd8, 0x01, 0xd8, 0x41, 0x04, 0xd9, 0x1a]), &of(&[0xd9, 0x01, 0xd8, 0x41, 0x04, 0xd8, 0x01, 0xd9, 0x1a]));
        assert_eq!((a.len(), b.len()), (1, 1), "{a:?} {b:?}");
    }

    // fld [ecx]; fadd [ecx+4]; fadd [ecx+8]; fstp [edx]
    const FIRST: [u8; 10] = [0xd9, 0x01, 0xd8, 0x41, 0x04, 0xd8, 0x41, 0x08, 0xd9, 0x1a];
    // fld [ecx]; fmul [ecx+4]; fld [ecx+4]; fmul [ecx+8]; fadd [ecx+4]; faddp; fstp [edx]
    const LATER: [u8; 18] = [0xd9, 0x01, 0xd8, 0x49, 0x04, 0xd9, 0x41, 0x04, 0xd8, 0x49, 0x08, 0xd8, 0x41, 0x04, 0xde, 0xc1, 0xd9, 0x1a];
    // The same with the first product added to the second's before the last is: fld; fmul; fld; fmul; faddp; fadd; fstp
    const OTHER: [u8; 18] = [0xd9, 0x01, 0xd8, 0x49, 0x04, 0xd9, 0x41, 0x04, 0xd8, 0x49, 0x08, 0xde, 0xc1, 0xd8, 0x41, 0x04, 0xd9, 0x1a];

    #[test]
    fn which_two_are_added_first_is_seen() {
        assert_eq!(unlike(&of(&FIRST), &of(&FIRST)), (vec![], vec![]));
        let (a, b) = unlike(&of(&LATER), &of(&OTHER));
        assert_eq!((a.len(), b.len()), (1, 1), "{a:?} {b:?}");
    }

    #[test]
    fn a_number_from_further_down_is_that_one() {
        // fld [ecx]; fld [ecx+4]; fadd [ecx+8]; fld st(1); fadd st, st(1); fstp [edx]
        let lower = [0xd9, 0x01, 0xd9, 0x41, 0x04, 0xd8, 0x41, 0x08, 0xd9, 0xc1, 0xd8, 0xc1, 0xd9, 0x1a];
        assert!(of(&lower).contains_key("((f4+f4)+f4)"), "{:?}", of(&lower));
    }

    #[test]
    fn a_sum_kept_in_a_float_on_the_way_is_another_sum() {
        // fld [ecx]; fadd [ecx+4]; fstp [ecx+16]; fld [ecx+16]; fadd [ecx+8]; fstp [edx]
        let rounded = [0xd9, 0x01, 0xd8, 0x41, 0x04, 0xd9, 0x59, 0x10, 0xd9, 0x41, 0x10, 0xd8, 0x41, 0x08, 0xd9, 0x1a];
        let (a, b) = unlike(&of(&FIRST), &of(&rounded));
        assert!(!a.is_empty() && !b.is_empty(), "{a:?} {b:?}");
    }
}

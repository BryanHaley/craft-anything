//! What functions refer to, compared over the whole program. One function by itself can't show that
//! a name is wrong: `Fire` may stand for one place in one function and for another in the next, and
//! each of them comes out exact. Here a name has one address, whoever uses it, and in functions
//! that don't come out the same the calls and constants they have in common are compared too.

use crate::object::{Compiled, Refers};
use crate::program::{Function, Program};
use crate::score::{Target, Token, address_in, compiled_tokens};
use std::collections::{BTreeMap, BTreeSet};

/// A use of something outside: what the compiled function calls it, and where the original has it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Use {
    pub name: String,
    pub at: u32,
}

/// A name that stands for more than one place, with the functions that use it for each.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Clash {
    pub name: String,
    pub places: BTreeMap<u32, Vec<u32>>,
}

/// How a function that didn't come out the same differs in what it uses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Other {
    /// Where the same instruction uses something else: its name, where that is, and where the
    /// original's is.
    pub wrong: Vec<(String, u32, u32)>,
    /// Functions the original calls more often, and those the source does, by how much.
    pub calls: BTreeMap<u32, i32>,
    /// Variables that only the original uses, and only the source.
    pub data: (BTreeSet<u32>, BTreeSet<u32>),
    /// Numbers that are only in the original, and only in the source.
    pub numbers: (BTreeSet<u32>, BTreeSet<u32>),
}

impl Other {
    pub fn is_none(&self) -> bool {
        *self == Self::default()
    }
}

/// Names each object file has for itself.
fn own(name: &str) -> bool {
    ["$", "??_C", "__real", ".", "__unwindfunclet", "__ehhandler", "__ehfuncinfo"].iter().any(|s| name.starts_with(s)) || name == "__except_list"
}

/// Instructions that are the same but for what they refer to, in order: places in `a` and `b`.
fn beside(a: &[Token], b: &[Token]) -> Vec<(usize, usize)> {
    let like = |x: &Token, y: &Token| x.like(y);
    let (n, m) = (a.len(), b.len());
    // Long ones are only compared up to where they part, from both ends.
    if n * m > 4_000_000 {
        let start = a.iter().zip(b).take_while(|(x, y)| like(x, y)).count();
        let end = a[start..].iter().rev().zip(b[start..].iter().rev()).take_while(|(x, y)| like(x, y)).count();
        return (0..start).map(|i| (i, i)).chain((0..end).rev().map(|i| (n - 1 - i, m - 1 - i))).collect();
    }
    let mut long = vec![0u16; (n + 1) * (m + 1)];
    let at = |i: usize, j: usize| i * (m + 1) + j;
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            long[at(i, j)] = if like(&a[i], &b[j]) { long[at(i + 1, j + 1)] + 1 } else { long[at(i + 1, j)].max(long[at(i, j + 1)]) };
        }
    }
    let (mut i, mut j, mut out) = (0, 0, Vec::new());
    while i < n && j < m {
        if like(&a[i], &b[j]) && long[at(i, j)] == long[at(i + 1, j + 1)] + 1 {
            out.push((i, j));
            (i, j) = (i + 1, j + 1);
        } else if long[at(i + 1, j)] >= long[at(i, j + 1)] {
            i += 1;
        } else {
            j += 1;
        }
    }
    out
}

/// Where a compiled function calls what the original's does in the same place: both, from the start.
pub fn calls(f: &Function, target: &Target, c: &Compiled) -> Vec<(u32, u32)> {
    let mine = compiled_tokens(c);
    let all = beside(&target.tokens, &mine).into_iter().map(|(i, j)| (&target.tokens[i], &mine[j]));
    all.filter(|(o, _)| o.text.is_call_near()).map(|(o, m)| (o.text.ip32().wrapping_sub(f.entry), m.at)).collect()
}

/// Everything a compiled function names, by where the original has the same thing.
pub fn uses(target: &Target, c: &Compiled) -> Vec<Use> {
    let mine = compiled_tokens(c);
    let mut out = Vec::new();
    for (i, j) in beside(&target.tokens, &mine) {
        let (o, m) = (&target.tokens[i], &mine[j]);
        for (k, _, _) in &m.refs {
            if let Some(Refers::Symbol { name, add, content: None }) = c.refs.get(&(m.at + u32::from(*k))).map(|r| &r.0)
                && !own(name)
                && let Some(value) = o.refers_to(*k)
            {
                out.push(Use { name: name.clone(), at: value.wrapping_sub(*add) });
            }
        }
    }
    out
}

/// Where each name is, by what most functions use it for, and those that stand for several places.
/// `exact` are the functions that came out the same: what they use is certain, so others only count
/// for names none of them has.
pub fn settle(all: &BTreeMap<u32, Vec<Use>>, exact: &BTreeSet<u32>) -> (BTreeMap<String, u32>, Vec<Clash>) {
    let mut by: BTreeMap<&str, BTreeMap<u32, Vec<u32>>> = BTreeMap::new();
    let certain: BTreeSet<&str> = all.iter().filter(|f| exact.contains(f.0)).flat_map(|f| f.1.iter().map(|u| u.name.as_str())).collect();
    for (f, uses) in all {
        for u in uses.iter().filter(|u| exact.contains(f) || !certain.contains(u.name.as_str())) {
            let e = by.entry(&u.name).or_default().entry(u.at).or_default();
            if e.last() != Some(f) {
                e.push(*f);
            }
        }
    }
    let mut out = (BTreeMap::new(), Vec::new());
    for (name, places) in by {
        let said = address_in(name);
        let most = places.iter().max_by_key(|p| p.1.len()).map(|p| *p.0);
        if let Some(at) = said.or(most) {
            out.0.insert(name.to_string(), at);
        }
        // Functions that aren't the same only show it when they agree with nothing.
        let sure = certain.contains(name);
        if sure && (places.len() > 1 || said.is_some_and(|s| !places.contains_key(&s))) {
            out.1.push(Clash { name: name.to_string(), places });
        }
    }
    out
}

/// What a function that didn't come out the same uses otherwise than the original's.
pub fn other(p: &Program, f: &Function, target: &Target, c: &Compiled, settled: &BTreeMap<String, u32>) -> Other {
    let mut out = Other::default();
    let known = |n: &str| settled.get(n).copied().or_else(|| address_in(n));
    let mut seen = BTreeSet::new();
    for u in uses(target, c) {
        if let Some(at) = known(&u.name)
            && at != u.at
            && seen.insert((u.name.clone(), u.at))
        {
            out.wrong.push((u.name, at, u.at));
        }
    }
    let mine = compiled_tokens(c);
    for t in &target.tokens {
        if t.text.is_call_near() && !f.contains(t.text.near_branch32()) {
            *out.calls.entry(t.text.near_branch32()).or_default() += 1;
        }
    }
    for t in mine.iter().filter(|t| t.text.is_call_near()) {
        let to = t.refs.iter().find_map(|k| match &c.refs.get(&(t.at + u32::from(k.0)))?.0 {
            Refers::Symbol { name, .. } => known(name),
            Refers::Inside(_) => None,
        });
        if let Some(to) = to {
            *out.calls.entry(to).or_default() -= 1;
        }
    }
    out.calls.retain(|_, n| *n != 0);
    // Where the program's variables are, whatever an instruction does there.
    let variable = |a: u32| p.image.sections.iter().any(|s| s.writable && !s.code && a.wrapping_sub(s.va) < s.size.max(s.raw));
    let theirs: BTreeSet<u32> = target
        .tokens
        .iter()
        .flat_map(|t| {
            let i = &t.text;
            let memory = i.op_kinds().any(|k| k == iced_x86::OpKind::Memory).then(|| i.memory_displacement32());
            let number = i.op_kinds().any(|k| k == iced_x86::OpKind::Immediate32).then(|| i.immediate32());
            [memory, number]
        })
        .flatten()
        .filter(|a| variable(*a))
        .collect();
    let ours: BTreeSet<u32> = mine
        .iter()
        .flat_map(|t| t.refs.iter().map(|k| t.at + u32::from(k.0)))
        .filter_map(|at| match &c.refs.get(&at)?.0 {
            Refers::Symbol { name, add, content: None } if !own(name) => Some(known(name)?.wrapping_add(*add)),
            _ => None,
        })
        .filter(|a| variable(*a))
        .collect();
    // What nothing is known of may be what the original has: only the source's own can be told then.
    let unknown = mine.iter().flat_map(|t| t.refs.iter().map(|k| t.at + u32::from(k.0))).any(|at| match c.refs.get(&at).map(|r| &r.0) {
        Some(Refers::Symbol { name, content, .. }) => content.is_none() && !own(name) && known(name).is_none(),
        _ => false,
    });
    // A text or table the object holds for itself has a place in the original, and starts as something.
    let holds = |a: &u32| p.image.u32(*a).is_some_and(|v| v != 0);
    out.data = (theirs.difference(&ours).filter(|a| !unknown && !holds(a)).copied().collect(), ours.difference(&theirs).copied().collect());
    // Numbers that say something: not how much room there is, nor how far something is in a frame.
    let numbers = |all: &[Token]| -> BTreeSet<u32> {
        all.iter()
            .filter(|t| t.refs.is_empty() && t.text.op_count() == 2 && t.text.op0_register() != iced_x86::Register::ESP)
            .filter(|t| t.text.op1_kind() == iced_x86::OpKind::Immediate32)
            .map(|t| t.text.immediate32())
            .filter(|n| (0x100..0xffff_ff00).contains(n) && !p.image.mapped(*n) && !variable(*n))
            .collect()
    };
    let (theirs, ours) = (numbers(&target.tokens), numbers(&mine));
    out.numbers = (theirs.difference(&ours).copied().collect(), ours.difference(&theirs).copied().collect());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uses_of(list: &[(&str, u32)]) -> Vec<Use> {
        list.iter().map(|(n, a)| Use { name: (*n).into(), at: *a }).collect()
    }

    #[test]
    fn a_name_two_exact_functions_use_for_two_places_is_wrong_in_one() {
        let all: BTreeMap<u32, Vec<Use>> =
            [(1, uses_of(&[("_fire", 0x500), ("_hose", 0x600)])), (2, uses_of(&[("_fire", 0x504), ("_hose", 0x600)])), (3, uses_of(&[("_fire", 0x500)]))]
                .into();
        let (settled, clashes) = settle(&all, &[1, 2, 3].into());
        assert_eq!(settled["_fire"], 0x500, "as most have it");
        assert_eq!(clashes.len(), 1);
        assert_eq!((clashes[0].name.as_str(), &clashes[0].places[&0x504]), ("_fire", &vec![2]));
    }

    #[test]
    fn a_function_that_isnt_the_same_doesnt_settle_a_name_an_exact_one_has() {
        let all: BTreeMap<u32, Vec<Use>> = [(1, uses_of(&[("_fire", 0x500)])), (2, uses_of(&[("_fire", 0x504)])), (3, uses_of(&[("_fire", 0x504)]))].into();
        let (settled, clashes) = settle(&all, &[1].into());
        assert_eq!((settled["_fire"], clashes.len()), (0x500, 0));
    }

    #[test]
    fn a_name_that_says_its_address_is_held_to_it() {
        let all: BTreeMap<u32, Vec<Use>> = [(1, uses_of(&[("_DAT_00500000", 0x0050_0004)]))].into();
        assert_eq!(settle(&all, &[1].into()).1.len(), 1);
    }
}

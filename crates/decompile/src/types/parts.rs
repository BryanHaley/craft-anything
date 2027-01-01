//! Objects inside others: how big each class is, as far as the program shows it, and which places
//! in a structure are objects of a class of their own.

use super::{Graph, Node, Term, Types};
use crate::program::Program;
use crate::tree::{Call, Expr, Role, Source, Stmt, Var, Where, Who, each_expr, each_stmt};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// What gives memory of a size it's told.
fn gives_memory(p: &Program, at: u32) -> bool {
    p.names.get(&at).is_some_and(|n| n.starts_with("??2@YAPAXI") || matches!(n.trim_start_matches('_'), "malloc"))
}

/// The largest a structure without a destructor is taken for by the room its objects have.
const SMALL: i32 = 64;

/// What the program's objects say of their classes.
#[derive(Debug, Default)]
pub struct Objects {
    /// How many bytes what each argument of a function points to can have, `this` being a member's
    /// first: what a good part of the objects it's given have, the smallest first, and no more than
    /// its callers' own class.
    pub(super) rooms: BTreeMap<(u32, u32), Vec<i32>>,
    /// A function whose class has an object in it, where, and that one's destructor.
    pub(super) parts: BTreeSet<(u32, i32, u32)>,
}

impl Objects {
    /// `plain` is each function with no objects made out, and `whole` the same with them.
    pub fn of(p: &Program, plain: &[Source], whole: &[Source]) -> Self {
        let mut out: BTreeMap<(u32, u32), Vec<i32>> = BTreeMap::new();
        let mut parts = BTreeSet::new();
        // The room there is for each class's objects in others, where none stands by itself.
        let mut gaps: BTreeMap<(u32, u32), i32> = BTreeMap::new();
        // An object may be read as two where something else is known of a part of it, or as one with
        // what's next to it, and a function of a base class works on larger ones.
        let mut sizes_of: BTreeMap<(u32, u32), BTreeMap<i32, u32>> = BTreeMap::new();
        let mut note = |at: (u32, u32), n: i32| *sizes_of.entry(at).or_default().entry(n).or_default() += 1;
        for s in whole {
            // How big each object with a destructor is, and which functions work on it.
            let mut sizes: HashMap<Var, i32> = HashMap::new();
            for t in s.things.values().filter(|t| t.many.is_none()) {
                match t.at {
                    Where::Local(v) => {
                        if let Some(Role::Object(n)) = s.vars.get(v).map(|x| &x.role) {
                            sizes.insert(v, *n as i32);
                            note((t.by, 0), *n as i32);
                        }
                    }
                    Where::Member(at) if s.member && t.by != 0 => _ = parts.insert((s.entry, at, t.by)),
                    _ => {}
                }
            }
            let mut within: Vec<(i32, u32)> = Vec::new();
            for t in s.things.values().filter(|_| s.member) {
                match (t.at, t.many) {
                    (_, Some(m)) => {
                        note((m.make, 0), m.size as i32);
                        note((m.end, 0), m.size as i32);
                    }
                    (Where::Member(at), None) if t.by != 0 => within.push((at, t.by)),
                    _ => {}
                }
            }
            within.sort_unstable();
            for n in within.windows(2).filter(|n| n[1].0 > n[0].0) {
                let gap = n[1].0 - n[0].0;
                gaps.entry((n[0].1, 0)).and_modify(|g| *g = gap.min(*g)).or_insert(gap);
            }
            each_expr(&s.body, &mut |e| {
                let Expr::Call(c) = e else { return };
                let Who::At { at, member, .. } = c.who else { return };
                for (k, a) in c.args.iter().enumerate() {
                    let Expr::Local(v, 0) = bare(a) else { continue };
                    // One without a destructor may have been taken for more or less than it is.
                    let all =
                        || s.vars.get(*v).and_then(|x| if let Role::Object(n) = x.role { Some(n as i32) } else { None }).filter(|n| (8..=SMALL).contains(n));
                    if let Some(n) = if k == 0 && member { sizes.get(v).copied().or_else(all) } else { all() } {
                        note((at, k as u32), n);
                    }
                }
            });
            each_stmt(&s.body, &mut |x| {
                let Stmt::Scope(k, make, _) = x else { return };
                let Some(Where::Local(v)) = s.things.get(k).map(|t| t.at) else { return };
                let Some(n) = sizes.get(&v) else { return };
                each_expr(make, &mut |e| {
                    if let Expr::Call(c) = e
                        && let Some((at, Expr::This)) = on(c)
                    {
                        note((at, 0), *n);
                    }
                });
            });
        }
        let mut own: BTreeSet<(u32, u32)> = BTreeSet::new();
        for s in plain {
            // Variables that only ever hold new memory of one size.
            let mut new: HashMap<Var, Option<i32>> = HashMap::new();
            each_stmt(&s.body, &mut |x| {
                if let Stmt::Set(v, e) = x {
                    let n = match bare(e) {
                        Expr::Call(c) if matches!(c.who, Who::At { at, .. } if gives_memory(p, at)) => match c.args.first() {
                            Some(Expr::Num(n, _)) => i32::try_from(*n).ok(),
                            _ => None,
                        },
                        _ => None,
                    };
                    new.entry(*v).and_modify(|o| *o = o.filter(|o| Some(*o) == n)).or_insert(n);
                }
            });
            each_expr(&s.body, &mut |e| {
                let Expr::Call(c) = e else { return };
                let Some((at, object)) = on(c) else { return };
                match bare(object) {
                    Expr::Var(v) => {
                        if let Some(Some(n)) = new.get(v) {
                            note((at, 0), *n);
                        }
                    }
                    Expr::This if s.member => {
                        own.insert((s.entry, at));
                    }
                    _ => {}
                }
            });
        }
        for (at, gap) in gaps {
            if let std::collections::btree_map::Entry::Vacant(e) = sizes_of.entry(at) {
                e.insert(BTreeMap::from([(gap, 1)]));
            }
        }
        out.extend(sizes_of.into_iter().map(|(at, n)| {
            let all: u32 = n.values().sum();
            (at, n.into_iter().filter(|x| 4 * x.1 >= all).map(|x| x.0).collect())
        }));
        loop {
            let mut some = false;
            for (from, to) in &own {
                let Some(n) = out.get(&(*from, 0)).and_then(|n| n.last()).copied() else { continue };
                let had = out.entry((*to, 0)).or_default();
                if had.last().is_none_or(|x| *x > n) {
                    had.retain(|x| *x < n);
                    had.push(n);
                    some = true;
                }
            }
            if !some {
                return Self { rooms: out, parts };
            }
        }
    }
}

/// An expression without what only makes it a number.
fn bare(e: &Expr) -> &Expr {
    match e {
        Expr::Cast(t, x) if t.size() == 4 && !t.is_float() => bare(x),
        e => e,
    }
}

/// The member function a call is of, and its object.
fn on(c: &Call) -> Option<(u32, &Expr)> {
    match c.who {
        Who::At { at, member: true, .. } => Some((at, c.args.first()?)),
        _ => None,
    }
}

impl Node {
    /// How far into it anything is looked at.
    pub(super) fn far(&self, short: bool) -> i32 {
        let uses = self.uses.keys().map(|(k, t)| k + t.bytes(short) as i32).max().unwrap_or(0);
        uses.max(self.holds.keys().map(|k| k + 4).max().unwrap_or(0)).max(self.parts.keys().map(|k| k + 1).max().unwrap_or(0))
    }
}

impl Graph {
    /// Say how big what each function's object is, where the function itself doesn't show more.
    pub(super) fn limit(&mut self, o: &Objects) {
        for ((at, k), sizes) in &o.rooms {
            let i = self.id(Term::Arg(*at, *k));
            let i = self.find(i);
            let far = self.nodes[i].far(self.short);
            if let Some(n) = sizes.iter().copied().find(|n| *n > 0 && far <= *n) {
                self.nodes[i].room = Some(self.nodes[i].room.map_or(n, |x| x.min(n)));
            }
        }
    }

    /// Join two unless each is known to be a structure of several members and few of them are the
    /// same: then one pointer that was used for both says little.
    pub(super) fn join_alike(&mut self, a: usize, b: usize, by: u32, doubtful: &mut Vec<(usize, usize, u32)>) {
        let (x, y) = (self.find(a), self.find(b));
        if x == y {
            return;
        }
        if self.unlike(x, y) {
            doubtful.push((a, b, by));
        } else {
            self.join(a, b);
        }
    }

    /// Whether two are known to be of different structures.
    pub(super) fn doubted(&self, a: usize, b: usize) -> bool {
        let (a, b) = (self.find(a), self.find(b));
        a != b && self.unlike(a, b)
    }

    fn unlike(&self, a: usize, b: usize) -> bool {
        const SEVERAL: usize = 4;
        // Every structure has something at its start.
        const START: i32 = 8;
        let places = |i: usize| self.nodes[i].uses.keys().map(|k| k.0).collect::<BTreeSet<_>>();
        let (x, y) = (places(a), places(b));
        let least = x.len().min(y.len());
        let further = |x: &BTreeSet<i32>| x.range(START..).next().is_some();
        least >= SEVERAL && x.intersection(&y).count() * 2 < least || further(&x) && further(&y) && !x.intersection(&y).any(|k| *k >= START)
    }

    /// Objects that functions are called on and those functions' own, `at` into what has them, joined
    /// where nothing speaks against it. Whether any were.
    pub(super) fn join_objects(&mut self, all: &[(usize, usize, i32)]) -> bool {
        let mut some = false;
        for (own, whole, at) in all {
            let (mut i, mut at) = (self.find(*whole), *at);
            for _ in 0..16 {
                let Some((k, x)) = self.nodes[i].parts.range(..=at).next_back().map(|(k, x)| (*k, self.find(*x))) else { break };
                if at - k >= self.size(x) || at == 0 && x == self.find(*own) {
                    break;
                }
                // The whole itself may be it, and not what's at its start.
                if at == 0 && self.agree(*own, i, 2) && !self.unlike(self.find(*own), i) {
                    break;
                }
                (i, at) = (x, at - k);
            }
            let own = self.find(*own);
            // As large as each other, where that's known of both.
            let sizes = (self.nodes[own].room, self.nodes[i].room);
            let alike = matches!(sizes, (Some(a), Some(b)) if a == b);
            if at == 0 && own != i && alike && !self.nodes[i].text && self.agree(own, i, 2) && !self.unlike(own, i) && !self.has(own, i) && !self.has(i, own) {
                self.unify(own, i);
                some |= self.find(own) == self.find(i);
            }
        }
        some
    }

    /// Those many places agree on are the same after all.
    pub(super) fn settle_doubts(&mut self, mut doubtful: Vec<(usize, usize, u32)>) {
        // Functions that say so.
        const MANY: usize = 3;
        loop {
            let mut times: BTreeMap<(usize, usize), BTreeSet<u32>> = BTreeMap::new();
            for (a, b, by) in &doubtful {
                let (a, b) = (self.find(*a), self.find(*b));
                if a != b {
                    times.entry((a.min(b), a.max(b))).or_default().insert(*by);
                }
            }
            let mut fits = times.into_iter().map(|(k, n)| (k, n.len())).filter(|(k, n)| (*n >= MANY || !self.unlike(k.0, k.1)) && self.agree(k.0, k.1, 2));
            let Some((first, n)) = fits.next() else { return };
            let ((a, b), _) = fits.fold((first, n), |x, y| if y.1 > x.1 { y } else { x });
            self.unify(a, b);
            if self.find(a) != self.find(b) {
                return;
            }
            doubtful.retain(|(x, y, _)| self.find(*x) != self.find(*y));
        }
    }

    /// Whether one is somewhere inside another.
    fn has(&self, whole: usize, part: usize) -> bool {
        let part = self.find(part);
        let (mut todo, mut seen) = (vec![self.find(whole)], BTreeSet::new());
        while let Some(i) = todo.pop() {
            if i == part {
                return true;
            }
            if seen.insert(i) {
                todo.extend(self.nodes[i].parts.values().map(|x| self.find(*x)));
            }
        }
        false
    }

    /// `part` is in `whole`, so far from its start.
    pub(super) fn put(&mut self, whole: usize, at: i32, part: usize) {
        let (whole, part) = (self.find(whole), self.find(part));
        if !(0..0x10000).contains(&at) || whole == part || self.has(part, whole) {
            return;
        }
        if self.nodes[whole].room.is_some_and(|n| at >= n) {
            return;
        }
        // A number where the other has a pointer says they're two things.
        let number = |i: usize| {
            let n = &self.nodes[self.find(i)];
            n.number && n.uses.is_empty() && n.holds.is_empty() && n.parts.is_empty()
        };
        let differ = |(k, x): (&i32, &usize)| self.nodes[whole].holds.get(&(at + k)).is_some_and(|y| number(*x) != number(*y));
        if self.nodes[whole].text || self.nodes[part].holds.iter().any(differ) {
            return;
        }
        match self.nodes[whole].parts.get(&at).copied() {
            Some(have) => {
                if !self.has(have, part) && !self.has(part, have) {
                    self.join(have, part);
                    // The one that has the other at its start is the whole of the two.
                    if self.find(have) != self.find(part) && !self.doubted(have, part) {
                        let (big, small) = if self.size(part) > self.size(have) { (part, have) } else { (have, part) };
                        self.nodes[whole].parts.insert(at, big);
                        if self.size(big) > self.size(small) && !self.nodes[big].parts.contains_key(&0) {
                            self.nodes[big].parts.insert(0, small);
                        }
                    }
                } else if self.has(part, have) {
                    self.nodes[whole].parts.insert(at, part);
                }
            }
            None => {
                self.nodes[whole].parts.insert(at, part);
            }
        }
    }

    /// How many bytes one has.
    pub(super) fn size(&self, i: usize) -> i32 {
        self.size_within(self.find(i), &mut HashMap::new())
    }

    /// `known` has what's worked out already, and nothing for what's being worked out.
    fn size_within(&self, i: usize, known: &mut HashMap<usize, i32>) -> i32 {
        let n = &self.nodes[i];
        if let Some(room) = n.room.or_else(|| known.get(&i).copied()) {
            return room;
        }
        known.insert(i, 1);
        let mut whole = n.uses.keys().map(|(k, t)| k + t.bytes(self.short) as i32).max().unwrap_or(0).max(1);
        for (k, x) in &n.parts {
            whole = whole.max(k + self.size_within(self.find(*x), known));
        }
        // One with a word in it has whole words.
        let whole = if whole >= 4 { (whole + 3) / 4 * 4 } else { whole };
        known.insert(i, whole);
        whole
    }

    /// Settle which parts there are: none that reaches into another or past the end of what it's
    /// in. What's looked at in one is the part's own.
    pub(super) fn settle(&mut self) {
        // The whole before what's in it.
        let mut order: Vec<usize> = Vec::new();
        let mut seen = BTreeSet::new();
        for i in 0..self.up.len() {
            if self.find(i) == i && !self.nodes[i].parts.is_empty() {
                self.after(i, &mut seen, &mut order);
            }
        }
        for i in order.into_iter().rev() {
            let parts: Vec<(i32, usize)> = std::mem::take(&mut self.nodes[i].parts).into_iter().map(|(k, x)| (k, self.find(x))).collect();
            let whole = self.nodes[i].room;
            let mut kept: BTreeMap<i32, usize> = BTreeMap::new();
            let mut end = 0;
            for (n, (k, x)) in parts.iter().copied().enumerate() {
                let mut size = self.size(x);
                // One nobody has seen all of goes on to the end of what's looked at last in it.
                if self.nodes[x].room.is_none() && k % 4 == 0 {
                    for (j, t) in self.nodes[i].uses.keys() {
                        let to = j + t.bytes(self.short) as i32;
                        if *j >= k && *j < k + size && to > k + size {
                            size = to - k;
                        }
                    }
                }
                // What starts further in it is in it, and not beside it.
                for (j, y) in parts[n + 1..].iter().take_while(|p| p.0 < k + size) {
                    let fits =
                        j + self.size(*y) <= k + size && self.nodes[x].parts.range(..=j - k).next_back().is_none_or(|(at, z)| at + self.size(*z) <= j - k);
                    if *y != x && fits && !self.has(*y, x) {
                        self.nodes[x].parts.insert(j - k, *y);
                    }
                }
                let next = parts[n + 1..].iter().find(|p| p.0 >= k + size || !self.nodes[x].parts.contains_key(&(p.0 - k))).map_or(i32::MAX, |p| p.0);
                let across = self.nodes[i].uses.keys().any(|(j, t)| {
                    let to = j + t.bytes(self.short) as i32;
                    *j < k + size && to > k + size || *j < k && to > k
                });
                let aligned = size < 4 || k % 4 == 0;
                if kept.is_empty() && self.rest_of(i, x, size) {
                    continue;
                }
                if k < end || k + size > next || across || !aligned || whole.is_some_and(|w| k + size > w) || k == 0 && whole == Some(size) || x == i {
                    continue;
                }
                kept.insert(k, x);
                end = k + size;
                let inside: Vec<_> = self.nodes[i].uses.keys().filter(|(j, _)| (k..k + size).contains(j)).copied().collect();
                for (j, t) in inside {
                    if let Some(times) = self.nodes[i].uses.remove(&(j, t)) {
                        *self.nodes[x].uses.entry((j - k, t)).or_default() += times;
                    }
                }
                let holds: Vec<_> = self.nodes[i].holds.range(k..k + size).map(|h| (*h.0, *h.1)).collect();
                for (j, to) in holds {
                    self.nodes[i].holds.remove(&j);
                    match self.nodes[x].holds.get(&(j - k)).copied() {
                        Some(have) => self.join(have, to),
                        None => _ = self.nodes[x].holds.insert(j - k, to),
                    }
                }
            }
            self.nodes[i].parts = kept;
        }
    }

    /// Whether `x`, in `i`, is only most of the same few numbers seen from further in, as
    /// when what works on two of three is handed where they start: no thing of its own.
    fn rest_of(&self, i: usize, x: usize, size: i32) -> bool {
        let (whole, part) = (&self.nodes[i], &self.nodes[x]);
        let all = whole.room.unwrap_or_else(|| whole.uses.keys().map(|(k, t)| k + t.bytes(self.short) as i32).max().unwrap_or(0));
        if part.called || part.table.is_some() || !part.parts.is_empty() || !part.holds.is_empty() || size >= all || 2 * size <= all {
            return false;
        }
        // What each place is most used as.
        let most = |n: &Node, at: i32| n.uses.iter().filter(|u| u.0.0 == at).max_by_key(|u| (u.1, u.0.1.is_float())).map(|u| u.0.1);
        let Some(first) = most(whole, 0) else { return false };
        let step = first.bytes(self.short).max(1) as usize;
        let same = |n: &Node, to: i32, none: bool| (0..to).step_by(step).all(|at| most(n, at).map_or(none, |t| t == first));
        same(whole, all, false) && same(part, size, true)
    }

    fn after(&self, i: usize, seen: &mut BTreeSet<usize>, out: &mut Vec<usize>) {
        if !seen.insert(i) {
            return;
        }
        for x in self.nodes[i].parts.values() {
            self.after(self.find(*x), seen, out);
        }
        out.push(i);
    }
}

impl Types {
    /// Say one structure is in another, unless that can't be written: it would be in itself, or
    /// something else is where it is.
    pub(super) fn put_part(&mut self, whole: usize, at: i32, part: usize, size: i32) {
        let end = |f: &super::Field| f.ty.bytes(self.short) as i32;
        let (l, x) = (&self.layouts[whole], &self.layouts[part]);
        let free = l.parts.range(..at + size).next_back().is_none_or(|(k, (_, n))| k + n <= at);
        let across = l.fields.range(..at + size).any(|(k, f)| *k < at && k + end(f) > at || *k >= at && k + end(f) > at + size);
        let fits = x.fields.iter().all(|(k, f)| k + end(f) <= size) && x.parts.iter().all(|(k, p)| k + p.1 <= size);
        if !free || across || !fits || l.room.is_some_and(|n| at + size > n) || self.is_in(part, whole) {
            return;
        }
        // It has to be as big as it's taken to be.
        self.layouts[part].plain = None;
        self.layouts[part].room = Some(size);
        let l = &mut self.layouts[whole];
        l.fields.retain(|k, _| !(at..at + size).contains(k));
        l.parts.insert(at, (part, size));
        l.plain = None;
    }

    /// Whether one structure is somewhere in another.
    fn is_in(&self, whole: usize, part: usize) -> bool {
        whole == part || self.layouts[whole].parts.values().any(|p| self.is_in(p.0, part))
    }
}

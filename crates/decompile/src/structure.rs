//! From blocks and jumps to `if`, loops and `switch`, keeping the original's order of blocks: the
//! branch falls through to what's written first.

use crate::cases;
use crate::program::Program;
use crate::raise::{Out, Piece, Raised};
use crate::tree::{Bin, Case, Expr, Loop, Stmt, Ty, Var, each_body_mut, each_expr, each_expr_mut, each_stmt};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

#[derive(Clone)]
struct Shaper<'a> {
    p: &'a Program,
    /// See [`Raised::together`].
    together: bool,
    /// See [`Raised::shares`].
    shares: bool,
    /// See [`Raised::plain`].
    plain: bool,
    /// See [`Raised::elses`].
    elses: HashMap<usize, u32>,
    /// See [`crate::language::Habits::elses_first`].
    elses_first: bool,
    b: Vec<Piece>,
    edges: HashMap<(usize, usize), Vec<Stmt>>,
    /// The block every way on from a block comes back together at.
    joins: Vec<Option<usize>>,
    dominators: Vec<Option<usize>>,
    loops: BTreeMap<usize, Natural>,
    done: HashSet<usize>,
    wanted: BTreeSet<u32>,
    budget: u32,
    /// See [`Raised::still`].
    still: bool,
    tests_last: bool,
    hops: BTreeSet<u32>,
    outward: bool,
    short: bool,
}

#[derive(Debug, Clone, Default)]
struct Natural {
    blocks: BTreeSet<usize>,
    latches: Vec<usize>,
    follow: Option<usize>,
}

/// Where the statements being written are.
#[derive(Debug, Clone, Default)]
struct Around {
    /// Reaching one of these ends the list: it's written by whoever asked.
    stops: Vec<usize>,
    /// What `continue` and `break` reach.
    next: Option<usize>,
    out: Option<usize>,
    header: Option<usize>,
    /// A `return` that's written each time it's reached.
    short: Option<usize>,
    /// Places further out, only reached by a jump.
    far: Vec<usize>,
}

impl Around {
    fn until(&self, more: impl IntoIterator<Item = usize>) -> Self {
        let mut a = self.clone();
        a.stops.extend(more);
        a
    }

    /// Inside a loop or a `switch`: what ended the lists outside is now far away.
    fn inside(&self, next: Option<usize>, out: Option<usize>, header: Option<usize>) -> Self {
        let mut far = self.far.clone();
        far.extend(&self.stops);
        far.extend(self.next);
        far.extend(self.out);
        far.retain(|f| Some(*f) != next && Some(*f) != out);
        Self { stops: Vec::new(), next, out, header, short: self.short, far }
    }

    fn leaves(&self, t: usize) -> bool {
        self.short == Some(t) || self.out == Some(t) || self.next == Some(t)
    }
}

pub fn structure(p: &Program, r: &Raised) -> Vec<Stmt> {
    let mut s = Shaper {
        p,
        together: r.together,
        shares: r.shares,
        plain: r.plain,
        elses: r.elses.clone(),
        elses_first: r.elses_first,
        b: r.blocks.clone(),
        edges: r.edges.clone(),
        joins: Vec::new(),
        dominators: Vec::new(),
        loops: BTreeMap::new(),
        done: HashSet::new(),
        wanted: BTreeSet::new(),
        budget: if p.object { 100_000 } else { (40 * r.blocks.len() as u32).max(4000) },
        still: r.still,
        tests_last: r.tests_last,
        hops: r.hops.clone(),
        outward: r.outward,
        short: r.short,
    };
    if p.kept {
        s.held_switches();
        s.fold_tests();
    }
    if r.picks {
        crate::picks::find(&mut s.b, &mut s.edges, &r.early, (p.image.short || r.elses_first, r.takes), r.asked.as_ref());
    }
    s.join_conditions();
    if r.parts {
        s.known_ways();
        s.own_returns();
        s.known_returns();
        s.asked_again();
        s.set_in_tests();
        s = s.parted(r);
    }
    let mut out = s.written(r);
    if p.image.short {
        mark_tests(&mut out);
    }
    if !s.hops.is_empty() {
        asides(&mut out, &s.hops);
    }
    out.splice(0..0, r.first.iter().cloned());
    tidy(&mut out);
    if p.visual && !p.object {
        last_test(&mut out);
    }
    out
}

/// After an `if` that returns nothing, the last test does too: `if (!a) return 0; if (!b) return 0;
/// return 1;`, where that `return 0` is one the compiler made of them all.
fn last_test(out: &mut Vec<Stmt>) {
    let zero = |b: &[Stmt]| matches!(b, [Stmt::Return(Some(Expr::Num(0, _)))]);
    let early = |s: &Stmt| matches!(s, Stmt::If(_, yes, no) if zero(yes) && no.is_empty());
    let n = out.len();
    if n >= 3
        && early(&out[n - 3])
        && zero(&out[n - 1..])
        && let Stmt::If(c, yes, no) = &out[n - 2]
        && no.is_empty()
        && matches!(yes.last(), Some(Stmt::Return(Some(_))))
        && !zero(yes)
    {
        let (c, yes) = (c.clone(), yes.clone());
        out.truncate(n - 2);
        out.push(Stmt::If(c.opposite(), vec![Stmt::Return(Some(Expr::num(0)))], Vec::new()));
        out.extend(yes);
    }
    if let [.., before, Stmt::Return(Some(e))] = &out[..]
        && early(before)
        && matches!(e, Expr::Bin(Bin::Ne, _, k) if matches!(**k, Expr::Num(0, _)))
    {
        let e = e.clone();
        out.pop();
        out.push(Stmt::If(e.opposite(), vec![Stmt::Return(Some(Expr::num(0)))], Vec::new()));
        out.push(Stmt::Return(Some(Expr::num(1))));
    }
}

pub fn succs(o: &Out) -> Vec<usize> {
    match o {
        Out::To(t) => vec![*t],
        Out::If(_, a, b) => vec![*a, *b],
        Out::Switch(_, t) => t.clone(),
        Out::Pick(_, t, d) => t.iter().map(|x| x.1).chain([*d]).collect(),
        _ => Vec::new(),
    }
}

fn dominators(b: &[Piece]) -> Vec<Option<usize>> {
    let next: Vec<Vec<usize>> = b.iter().map(|p| succs(&p.out)).collect();
    tree(b.len(), 0, &next)
}

/// Blocks from which every way ends in a return or a stop of its own, not in the one place the
/// others go to.
fn leaving(b: &[Piece]) -> Vec<bool> {
    let returns = |k: &usize| matches!(b[*k].out, Out::Return(_));
    let main = (0..b.len()).filter(returns).max_by_key(|k| (b[*k].preds.len(), *k)).filter(|k| b[*k].preds.len() > 1);
    let Some(main) = main else { return vec![false; b.len()] };
    let mut out: Vec<bool> = (0..b.len()).map(|k| k != main && matches!(b[k].out, Out::Return(_) | Out::Stop)).collect();
    loop {
        let more: Vec<usize> = (0..b.len())
            .filter(|k| {
                let s = succs(&b[*k].out);
                !out[*k] && !s.is_empty() && s.iter().all(|t| out[*t])
            })
            .collect();
        if more.is_empty() {
            return out;
        }
        more.into_iter().for_each(|k| out[k] = true);
    }
}

/// Immediate postdominators, all ends taken as going to one more block; ways that leave early count
/// only for the blocks on them.
fn joins(b: &[Piece], leaving: &[bool]) -> Vec<Option<usize>> {
    let n = b.len();
    let mut back = vec![Vec::new(); n + 1];
    for (k, p) in b.iter().enumerate() {
        let s = succs(&p.out);
        for t in s.iter().filter(|t| leaving[k] || !leaving[**t]) {
            back[*t].push(k);
        }
        if s.is_empty() {
            back[n].push(k);
        }
    }
    tree(n + 1, n, &back).into_iter().take(n).map(|j| j.filter(|j| *j != n)).collect()
}

/// Each node's immediate dominator from `root`.
fn tree(n: usize, root: usize, next: &[Vec<usize>]) -> Vec<Option<usize>> {
    let (mut order, mut seen) = (Vec::new(), vec![false; n]);
    let mut stack = vec![(root, 0)];
    seen[root] = true;
    while let Some((b, k)) = stack.pop() {
        if let Some(t) = next[b].get(k) {
            stack.push((b, k + 1));
            if !seen[*t] {
                seen[*t] = true;
                stack.push((*t, 0));
            }
        } else {
            order.push(b);
        }
    }
    order.reverse();
    let mut place = vec![usize::MAX; n];
    for (k, b) in order.iter().enumerate() {
        place[*b] = k;
    }
    let mut preds = vec![Vec::new(); n];
    for (b, t) in next.iter().enumerate() {
        for t in t {
            preds[*t].push(b);
        }
    }
    let mut dom: Vec<Option<usize>> = vec![None; n];
    dom[root] = Some(root);
    let mut changed = true;
    while changed {
        changed = false;
        for b in order.iter().skip(1) {
            let mut new: Option<usize> = None;
            for p in &preds[*b] {
                if dom[*p].is_none() {
                    continue;
                }
                new = Some(match new {
                    None => *p,
                    Some(mut x) => {
                        let mut y = *p;
                        while x != y {
                            while place[x] > place[y] {
                                x = dom[x].unwrap_or(root);
                            }
                            while place[y] > place[x] {
                                y = dom[y].unwrap_or(root);
                            }
                        }
                        x
                    }
                });
            }
            if dom[*b] != new {
                dom[*b] = new;
                changed = true;
            }
        }
    }
    dom[root] = None;
    dom
}

fn calls(e: &Expr) -> bool {
    let mut found = false;
    e.each(&mut |e| found |= matches!(e, Expr::Call(_) | Expr::Made(..)));
    found
}

/// The jumps left.
fn jumps(b: &[Stmt]) -> usize {
    let mut n = 0;
    each_stmt(b, &mut |s| n += usize::from(matches!(s, Stmt::Goto(_))));
    n
}

/// The ways out written.
fn returns(b: &[Stmt]) -> usize {
    let mut n = 0;
    each_stmt(b, &mut |s| n += usize::from(matches!(s, Stmt::Return(_))));
    n
}

/// A block's statements after what's set on the way to it, with what only it reads written where it's read.
fn with_edge(edge: Vec<Stmt>, mut body: Vec<Stmt>, out: &mut Out, only: &dyn Fn(Var) -> bool) -> Vec<Stmt> {
    let mut kept: Vec<Stmt> = Vec::new();
    for s in edge.into_iter().rev() {
        let Stmt::Set(v, e) = &s else {
            kept.insert(0, s);
            continue;
        };
        let own = Expr::Var(*v);
        let (mut reads, mut first) = (0, 0);
        for (k, x) in body.iter().enumerate() {
            each_expr(std::slice::from_ref(x), &mut |e| {
                reads += usize::from(*e == own);
                first += usize::from(k == 0 && *e == own);
            });
        }
        let mut last = 0;
        if let Out::Return(Some(e)) = &*out {
            e.each(&mut |e| last += usize::from(*e == own));
        }
        let mut names = BTreeSet::new();
        let mut memory = false;
        e.each(&mut |x| match x {
            Expr::Var(v) => {
                names.insert(*v);
            }
            Expr::At(..) | Expr::Call(_) | Expr::Made(..) | Expr::Assign(..) | Expr::Step(..) | Expr::Stepped(..) => memory = true,
            _ => {}
        });
        // What the others are set to can't be one it reads, nor what the block sets before.
        let set = |b: &[Stmt]| b.iter().any(|s| matches!(s, Stmt::Set(x, _) if names.contains(x)));
        let still = !set(&kept) && !set(&body);
        let fits = still
            && only(*v)
            && if memory {
                reads + last == 1 && (first == 1 || body.is_empty() && kept.is_empty())
            } else {
                reads + last > 0 && (reads + last == 1 || matches!(e, Expr::Num(..) | Expr::Var(_)))
            };
        if !fits {
            kept.insert(0, s);
            continue;
        }
        let e = e.clone();
        let mut put = |x: &mut Expr| {
            if *x == own {
                *x = e.clone();
            }
        };
        each_expr_mut(&mut body, &mut put);
        if let Out::Return(Some(x)) = out {
            x.each_mut(&mut put);
        }
    }
    kept.append(&mut body);
    kept
}

impl<'a> Shaper<'a> {
    fn written(&mut self, r: &Raised) -> Vec<Stmt> {
        self.dominators = dominators(&self.b);
        self.joins = joins(&self.b, &if r.leaves { leaving(&self.b) } else { vec![false; self.b.len()] });
        self.find_loops();
        let mut out = Vec::new();
        self.walk(Some(0), &Around::default(), &mut out);
        // Blocks only reached by a `goto`.
        for _ in 0..self.b.len() {
            let next = (0..self.b.len()).find(|k| self.wanted.contains(&self.b[*k].start) && !self.done.contains(k));
            let Some(k) = next else { break };
            self.walk(Some(k), &Around::default(), &mut out);
        }
        out
    }

    /// The blocks with each of the short ones a jump would be needed to written out on every way to it,
    /// as long as that leaves fewer jumps.
    fn parted(self, r: &Raised) -> Self {
        let mut best = self;
        let tried = |s: &Self| {
            let mut t = s.clone();
            let out = t.written(r);
            ((jumps(&out), returns(&out)), t.wanted, t.loops.keys().copied().collect::<BTreeSet<usize>>())
        };
        let (mut left, mut wanted, mut heads) = tried(&best);
        let mut refused = BTreeSet::new();
        for _ in 0..40 {
            if best.b.len() > 600 {
                break;
            }
            let short = |k: &usize| {
                let p = &best.b[*k];
                *k != 0
                    && !best.done.contains(k)
                    && !heads.contains(k)
                    && !refused.contains(&p.start)
                    && (wanted.contains(&p.start) && left.0 > 0 || best.numbered(*k))
                    && p.preds.len() > 1
                    // Of several alike the last is kept.
                    && p.preds.iter().all(|q| best.b[*q].start < p.start)
                    && p.body.len() <= 4
                    && matches!(p.out, Out::To(_) | Out::Return(_) | Out::Stop)
                    && p.body.iter().all(|s| matches!(s, Stmt::Set(..) | Stmt::Store(..) | Stmt::Do(_)))
            };
            let Some(k) = (0..best.b.len()).find(short) else { break };
            let mut next = best.clone();
            if best.numbered(k) {
                next.numbers_on_the_way(k);
            }
            next.part(k);
            let (n, w, h) = tried(&next);
            // Without a jump less, one way out less will do.
            if n.0 < left.0 || best.numbered(k) && n.0 == left.0 && n.1 < left.1 {
                (best, left, wanted, heads) = (next, n, w, h);
            } else {
                refused.insert(best.b[k].start);
            }
        }
        best
    }

    /// The variables a block stores, where that's all it does and it goes on to the one way out others go to
    /// as well.
    fn only_stores(&self, k: usize) -> Option<BTreeSet<Var>> {
        let p = &self.b[k];
        let Out::To(r) = p.out else { return None };
        let mut read = BTreeSet::new();
        each_expr(&p.body, &mut |e| read.extend(if let Expr::Var(v) = e { Some(*v) } else { None }));
        let fits = !p.body.is_empty() && p.body.iter().all(|s| matches!(s, Stmt::Store(..))) && matches!(self.b[r].out, Out::Return(_));
        (fits && self.b[r].preds.len() > 1).then_some(read)
    }

    /// The number a way to a block ends with setting a variable to for it.
    fn number_for(&self, q: usize, k: usize, read: &BTreeSet<Var>) -> Option<Stmt> {
        let on = self.edges.get(&(q, k)).filter(|e| e.len() == 1).and_then(|e| e.last());
        let last = on.or_else(|| self.b[q].body.last())?;
        matches!(last, Stmt::Set(v, Expr::Num(..)) if read.contains(v)).then(|| last.clone())
    }

    /// Whether a block only stores numbers that the ways to it set: each way may have stored its own.
    fn numbered(&self, k: usize) -> bool {
        let Some(read) = self.only_stores(k) else { return false };
        self.b[k].preds.iter().filter(|q| self.number_for(**q, k, &read).is_some()).count() > 1
    }

    /// Have such numbers set on the way to the block itself, where nothing else reads them.
    fn numbers_on_the_way(&mut self, k: usize) {
        let Some(read) = self.only_stores(k) else { return };
        for q in self.b[k].preds.clone() {
            let Some(Stmt::Set(v, e)) = self.number_for(q, k, &read).filter(|_| !self.edges.contains_key(&(q, k))) else { continue };
            let mut others = 0;
            for (j, p) in self.b.iter().enumerate().filter(|(j, _)| *j != k) {
                each_expr(&p.body, &mut |e| others += usize::from(*e == Expr::Var(v)));
                if let Out::If(e, ..) | Out::Switch(e, _) | Out::Pick(e, ..) | Out::Return(Some(e)) = &p.out {
                    e.each(&mut |e| others += usize::from(j != k && *e == Expr::Var(v)));
                }
            }
            if others == 0 {
                self.b[q].body.pop();
                self.edges.insert((q, k), vec![Stmt::Set(v, e)]);
            }
        }
    }

    /// `if (c) { ...; if (c) goto on; } other; on:` asks what it knows: it was `if (c) ...; if (!c) other;`,
    /// and the compiler has the first test go past the second.
    fn asked_again(&mut self) {
        for k in 0..self.b.len() {
            let [p, q] = self.b[k].preds[..] else { continue };
            for (p, q) in [(p, q), (q, p)] {
                let (Out::If(c, y, n), Out::If(d, u, w)) = (self.b[p].out.clone(), self.b[q].out.clone()) else { continue };
                let (away, on) = (if y == k { n } else { y }, if u == k { w } else { u });
                let alike = c == d && (y == k) == (u == k) || c.clone().opposite() == d && (y == k) != (u == k);
                let into = self.b[away].preds == [p] && p != q;
                let plain = ![(p, k), (q, k), (q, on)].iter().any(|e| self.edges.contains_key(e)) && y != n && u != w;
                let goes_on = matches!(self.b[k].out, Out::To(t) if t == on);
                // Asked right after it was, it says the same.
                let mut does = false;
                c.each(&mut |e| does |= matches!(e, Expr::Call(_) | Expr::Made(..) | Expr::Assign(..) | Expr::Step(..) | Expr::Stepped(..)));
                if !alike || !into || !plain || !goes_on || does || self.done.contains(&k) {
                    continue;
                }
                let new = self.b.len();
                self.b.push(Piece { start: self.b[q].start | 2, body: Vec::new(), out: Out::If(d, u, w), preds: vec![p, q] });
                self.b[q].out = Out::To(new);
                if let Out::If(_, y, n) = &mut self.b[p].out {
                    *(if *y == k { y } else { n }) = new;
                }
                self.b[k].preds = vec![new];
                self.b[on].preds.iter_mut().filter(|x| **x == q).for_each(|x| *x = new);
                break;
            }
        }
    }

    /// What a condition was found to be on the way to a block, where nothing it reads changed since.
    fn known(&self, c: &Expr, mut from: usize, mut to: usize) -> Option<bool> {
        let (mut vars, mut memory, mut does) = (BTreeSet::new(), false, false);
        c.each(&mut |e| match e {
            Expr::Var(v) => {
                vars.insert(*v);
            }
            Expr::At(..) => memory = true,
            Expr::Call(_) | Expr::Made(..) | Expr::Assign(..) | Expr::Step(..) | Expr::Stepped(..) => does = true,
            _ => {}
        });
        let changes = |s: &Stmt| match s {
            Stmt::Set(v, e) => vars.contains(v) || memory && calls(e),
            _ => memory,
        };
        for _ in 0..12 {
            if does || self.edges.get(&(from, to)).is_some_and(|e| e.iter().any(changes)) {
                return None;
            }
            match &self.b[from].out {
                Out::If(d, y, n) if y != n => {
                    if d == c {
                        return Some(*y == to);
                    }
                    if d.clone().opposite() == *c {
                        return Some(*n == to);
                    }
                }
                Out::To(_) => {}
                _ => return None,
            }
            let [up] = self.b[from].preds[..] else { return None };
            if self.b[from].body.iter().any(changes) {
                return None;
            }
            (from, to) = (up, from);
        }
        None
    }

    /// Instructions done on a condition with others between them ask it again: every way there knows.
    fn known_ways(&mut self) {
        for j in 0..self.b.len() {
            let Out::If(c, yes, no) = self.b[j].out.clone() else { continue };
            if self.done.contains(&j) || !self.b[j].body.is_empty() || yes == no || [yes, no].contains(&j) || self.b[j].preds.is_empty() {
                continue;
            }
            let ways: Option<Vec<(usize, usize)>> = self.b[j].preds.iter().map(|p| self.known(&c, *p, j).map(|t| (*p, if t { yes } else { no }))).collect();
            let Some(ways) = ways else { continue };
            // What's set on the way out of here would have to go along.
            if [yes, no].iter().any(|t| self.edges.contains_key(&(j, *t))) || ways.iter().any(|(p, _)| self.edges.contains_key(&(*p, j)) || *p == j) {
                continue;
            }
            for (p, t) in ways {
                match &mut self.b[p].out {
                    Out::To(x) => *x = t,
                    Out::If(_, a, b) => [a, b].into_iter().filter(|x| **x == j).for_each(|x| *x = t),
                    _ => continue,
                }
                self.b[t].preds.push(p);
            }
            for t in [yes, no] {
                self.b[t].preds.retain(|p| *p != j);
            }
            self.b[j].preds.clear();
            self.b[j].out = Out::Stop;
            self.done.insert(j);
        }
    }

    /// A number just found to be nothing, and given back without being copied there, was written as
    /// nothing: ADS leaves out setting a register to the nothing it has.
    fn known_returns(&mut self) {
        let mut ways: Vec<(usize, Expr, bool)> = Vec::new();
        for k in 0..self.b.len() {
            let Out::Return(Some(e @ Expr::Var(_))) = &self.b[k].out else { continue };
            // `mov rd, rm`, on any condition.
            let copied = self.p.image.u32(self.b[k].start & !3).is_some_and(|w| w & 0x0fff_0ff0 == 0x01a0_0000);
            if self.done.contains(&k) {
                continue;
            }
            // Or `movs r0, rm` as it was looked at.
            let there = |w: u32| w & 0x0fef_fff0 == 0x01a0_0000 && w & 15 != 0;
            let block = |p: &usize| (self.b[*p].start & !3..).step_by(4).map_while(|a| self.p.image.u32(a)).take(60).take_while(|w| w >> 25 & 7 != 5);
            // But where a number goes there on the other way, `return x ? 1 : 0;` looks so too.
            let either = |p: &usize| {
                let all: Vec<u32> = block(p).collect();
                all.windows(2).any(|w| w[0] & 0x0fff_fff0 == 0x01b0_0000 && w[0] & 15 != 0 && w[1] & 0x0fff_f000 == 0x03a0_0000 && w[1] >> 28 != 14)
            };
            let copied = copied || self.b[k].preds.iter().any(|p| block(p).any(there) && !either(p));
            if copied || !self.b[k].body.is_empty() || self.b[k].preds.is_empty() {
                ways.push((k, e.clone(), false));
                continue;
            }
            let zero = Expr::bin(Bin::Eq, e.clone(), Expr::num(0));
            let nothing = self.b[k].preds.iter().all(|p| self.known(&zero, *p, k) == Some(true));
            ways.push((k, e.clone(), nothing));
        }
        // Where it's given back as something too, all ways go to one `return`.
        for (k, e, _) in ways.iter().filter(|w| w.2) {
            if ways.iter().all(|w| w.1 != *e || w.2) {
                self.b[*k].out = Out::Return(Some(Expr::num(0)));
            }
        }
    }

    /// A loop's test that comes after its body and is jumped to at first is all that's done there: what
    /// it sets is set inside it, as in `while ((c = f()) != 0)`.
    fn set_in_tests(&mut self) {
        for k in 0..self.b.len() {
            let x = &self.b[k];
            let Out::If(_, yes, no) = x.out else { continue };
            let back = [yes, no].into_iter().find(|t| *t != k && self.b[*t].start < x.start);
            let Some(back) = back.filter(|_| !x.body.is_empty() && !self.done.contains(&k)) else { continue };
            let jumped = |p: &usize| matches!(self.b[*p].out, Out::To(t) if t == k) && self.b[*p].start < self.b[back].start;
            if !x.preds.iter().any(jumped) {
                continue;
            }
            if let Some(whole) = self.with_sets(k) {
                self.b[k].body.clear();
                self.b[k].out = Out::If(whole, yes, no);
            }
        }
    }

    /// Several ways that give back one number go through one block, and that on to where every way out
    /// goes: it gives the number back itself.
    fn own_returns(&mut self) {
        for k in 0..self.b.len() {
            let Out::To(r) = self.b[k].out else { continue };
            let Out::Return(Some(Expr::Var(v))) = &self.b[r].out else { continue };
            if self.done.contains(&k) || self.b[k].preds.len() < 2 || !self.b[r].body.is_empty() || self.b[r].preds.len() < 2 {
                continue;
            }
            let all: Vec<&Stmt> = self.b[k].body.iter().chain(self.edges.get(&(k, r)).into_iter().flatten()).collect();
            if let [Stmt::Set(x, n @ Expr::Num(..))] = all[..]
                && x == v
            {
                self.b[k].out = Out::Return(Some(n.clone()));
                self.b[k].body.clear();
                self.b[r].preds.retain(|p| *p != k);
                self.edges.remove(&(k, r));
            }
        }
    }

    /// Give each way to a block one of its own.
    fn part(&mut self, k: usize) {
        let old = self.b[k].clone();
        let reads = |b: &[Stmt], v: Var| {
            let mut found = false;
            each_expr(b, &mut |e| found |= *e == Expr::Var(v) || matches!(e, Expr::Local(x, _) | Expr::Stepped(x, _) if *x == v));
            found
        };
        // Read nowhere but here, on any way.
        let others: Vec<&Piece> = self.b.iter().enumerate().filter(|(j, _)| *j != k && !self.done.contains(j)).map(|(_, p)| p).collect();
        let ends = |o: &Out, v: Var| {
            let mut found = false;
            if let Out::If(e, ..) | Out::Switch(e, _) | Out::Pick(e, ..) | Out::Return(Some(e)) = o {
                e.each(&mut |e| found |= *e == Expr::Var(v));
            }
            found
        };
        let edges: Vec<Vec<Stmt>> = self.edges.values().cloned().collect();
        let only = |v: Var| !others.iter().any(|p| reads(&p.body, v) || ends(&p.out, v)) && !edges.iter().any(|e| reads(e, v));
        let mut new = Vec::new();
        for (n, from) in old.preds.iter().enumerate() {
            let mut own = old.clone();
            own.preds = vec![*from];
            own.start = 0xf000_0000 + ((self.b.len() + n) as u32) * 4;
            let edge = self.edges.get(&(*from, k)).cloned().unwrap_or_default();
            own.body = with_edge(edge, own.body, &mut own.out, &only);
            new.push((*from, own));
        }
        let on = succs(&old.out);
        for (from, own) in new {
            let at = self.b.len();
            self.edges.remove(&(from, k));
            match &mut self.b[from].out {
                Out::To(t) => *t = at,
                Out::If(_, a, b) => [a, b].into_iter().filter(|t| **t == k).for_each(|t| *t = at),
                Out::Switch(_, t) => t.iter_mut().filter(|t| **t == k).for_each(|t| *t = at),
                Out::Pick(_, t, d) => t.iter_mut().map(|t| &mut t.1).chain([d]).filter(|t| **t == k).for_each(|t| *t = at),
                _ => {}
            }
            for t in &on {
                self.b[*t].preds.push(at);
                if let Some(e) = self.edges.get(&(k, *t)).cloned() {
                    self.edges.insert((at, *t), e);
                }
            }
            self.b.push(own);
        }
        for t in on {
            self.b[t].preds.retain(|p| *p != k);
            self.edges.remove(&(k, t));
        }
        self.b[k].preds.clear();
        self.b[k].out = Out::Stop;
        self.b[k].body.clear();
        self.done.insert(k);
    }
}

impl Shaper<'_> {
    /// `a && b`, `a || b`: a block that only tests, reached from one other test, sharing a way out.
    fn join_conditions(&mut self) {
        while let Some((a, gone, out)) = self.next_condition() {
            for t in succs(&self.b[gone].out) {
                let p = &mut self.b[t].preds;
                p.retain(|x| *x != gone);
                if !p.contains(&a) {
                    p.push(a);
                }
            }
            for t in succs(&out) {
                if let Some(e) = self.edges.remove(&(gone, t)) {
                    self.edges.insert((a, t), e);
                }
            }
            self.b[a].out = out;
            self.b[gone].preds.clear();
            self.b[gone].out = Out::Stop;
            self.done.insert(gone);
        }
    }

    fn next_condition(&self) -> Option<(usize, usize, Out)> {
        for a in 0..self.b.len() {
            let Out::If(ca, yes, no) = &self.b[a].out else { continue };
            for (next, other, falls) in [(*no, *yes, true), (*yes, *no, false)] {
                // One further up was a statement in a loop, where nothing moves blocks.
                if self.still && self.b[next].start < self.b[a].start {
                    continue;
                }
                let folded = if self.b[next].body.is_empty() { None } else { self.folded(next, other) };
                if next == a
                    || next == other
                    || !self.b[next].body.is_empty() && folded.is_none()
                    || self.b[next].preds != [a]
                    || self.edges.contains_key(&(a, next))
                {
                    continue;
                }
                let Out::If(cb, y2, n2) = &self.b[next].out else { continue };
                let cb = folded.as_ref().unwrap_or(cb);
                if y2 == n2 || self.returns_apart(a, next, other) || self.edges.get(&(a, other)) != self.edges.get(&(next, other)) {
                    continue;
                }
                // What takes `a` on to the second test.
                let go = if falls { ca.clone().opposite() } else { ca.clone() };
                if *y2 == other {
                    return Some((a, next, Out::If(Expr::bin(Bin::Either, go.opposite(), cb.clone()), other, *n2)));
                }
                if *n2 == other {
                    return Some((a, next, Out::If(Expr::bin(Bin::Both, go, cb.clone()), *y2, other)));
                }
            }
        }
        None
    }

    /// Where nothing was optimised, a value kept past a change of its place was `v++`, and a loop's
    /// test does what's before it: `while (++s < end)`.
    fn fold_tests(&mut self) {
        for k in 0..self.b.len() {
            let Out::If(c, yes, no) = self.b[k].out.clone() else { continue };
            let mut c = c;
            let body = &mut self.b[k].body;
            if let [.., Stmt::Set(t, old), Stmt::Store(ty, a, Expr::Bin(o @ (Bin::Add | Bin::Sub), x, n), _)] = &body[..]
                && matches!(**n, Expr::Num(1 | -1, _))
                && matches!(old, Expr::At(u, b) if u.size() == ty.size() && **b == *a)
                && **x == *old
                && let Some(first) = first_read(&mut c, &Expr::Var(*t))
            {
                let up = (*o == Bin::Add) == matches!(**n, Expr::Num(1, _));
                *first = Expr::Step(Box::new(old.clone()), if up { 1 } else { -1 });
                let n = body.len() - 2;
                body.truncate(n);
            }
            // The first block of a loop is gone back to from further on.
            let again = self.b[k].preds.iter().any(|p| *p >= k);
            if again && !self.b[k].body.is_empty() && self.b[k].body.len() <= 2 {
                self.b[k].out = Out::If(c.clone(), yes, no);
                if let Some(whole) = self.with_sets(k) {
                    self.b[k].body.clear();
                    c = whole;
                }
            }
            self.b[k].out = Out::If(c, yes, no);
        }
    }

    /// A block's test with what it sets first written inside it: `a || (x = f()) != 0`.
    fn folded(&self, k: usize, other: usize) -> Option<Expr> {
        let p = &self.b[k];
        let Out::If(_, yes, _) = &p.out else { return None };
        // With nothing but the way past it shared, it's an `if` inside another.
        let either = *yes == other;
        let apart = self.b[other].preds.iter().all(|q| *q == k || p.preds.contains(q));
        if !self.p.object || p.body.len() > 2 || !(either || apart) {
            return None;
        }
        self.with_sets(k)
    }

    fn with_sets(&self, k: usize) -> Option<Expr> {
        let p = &self.b[k];
        let Out::If(c, ..) = &p.out else { return None };
        let mut c = c.clone();
        for s in p.body.iter().rev() {
            let (to, e) = match s {
                Stmt::Set(v, e) => (Expr::Var(*v), e),
                Stmt::Store(t, a, e, _) => (Expr::At(*t, Box::new(a.clone())), e),
                _ => return None,
            };
            let first = first_read(&mut c, &to)?;
            *first = Expr::Assign(Box::new(to), Box::new(e.clone()));
        }
        Some(c)
    }

    /// Where the two ways of a branch come together, when some of the paths return before.
    fn later_join(&self, b: usize, inside: Option<&Natural>) -> Option<usize> {
        let Out::If(_, yes, no) = self.b[b].out else { return None };
        if !self.p.object {
            return None;
        }
        let stays = |t: usize| inside.is_none_or(|l| l.blocks.contains(&t) && !l.latches.is_empty()) && t > b;
        let reach = |from: usize, but: usize| {
            let (mut seen, mut todo) = (BTreeSet::new(), vec![from]);
            while let Some(x) = todo.pop() {
                if x != but && stays(x) && seen.insert(x) {
                    todo.extend(succs(&self.b[x].out));
                }
            }
            seen
        };
        let (one, two) = (reach(yes, usize::MAX), reach(no, usize::MAX));
        let mut both = one.intersection(&two).copied().filter(|j| self.p.kept || !matches!(self.b[*j].out, Out::Return(_))).take(40);
        both.find(|j| reach(yes, *j).intersection(&reach(no, *j)).all(|x| !self.p.kept && matches!(self.b[*x].out, Out::Return(_))))
    }

    /// Whether two tests go to one return that stands right after one of them. The compiler puts
    /// what `a || b` returns after everything else, and joins the returns of two `if`s where one is.
    fn returns_apart(&self, a: usize, next: usize, other: usize) -> bool {
        (self.p.object || self.p.visual)
            && !self.p.kept
            && (other == a + 1 || other == next + 1)
            && self.b[other].body.is_empty()
            && matches!(self.b[other].out, Out::Return(Some(_)))
    }

    fn dominates(&self, a: usize, mut b: usize) -> bool {
        loop {
            if a == b {
                return true;
            }
            match self.dominators[b] {
                Some(d) => b = d,
                None => return false,
            }
        }
    }

    fn find_loops(&mut self) {
        for b in 0..self.b.len() {
            if self.done.contains(&b) {
                continue;
            }
            for h in succs(&self.b[b].out) {
                if !self.dominates(h, b) {
                    continue;
                }
                let l = self.loops.entry(h).or_default();
                if !l.latches.contains(&b) {
                    l.latches.push(b);
                }
                l.blocks.insert(h);
                let mut todo = vec![b];
                while let Some(x) = todo.pop() {
                    if l.blocks.insert(x) {
                        todo.extend(&self.b[x].preds);
                    }
                }
            }
        }
        let heads: Vec<usize> = self.loops.keys().copied().collect();
        for h in heads {
            let l = self.loops[&h].clone();
            let mut exits: BTreeSet<usize> = BTreeSet::new();
            for x in &l.blocks {
                exits.extend(succs(&self.b[*x].out).into_iter().filter(|t| !l.blocks.contains(t)));
            }
            // Out from the last test, or the first; else the nearest block after the loop.
            let latch = *l.latches.iter().max().unwrap_or(&h);
            let from = |x: usize| succs(&self.b[x].out).into_iter().find(|t| !l.blocks.contains(t));
            let last = l.blocks.iter().max().copied().unwrap_or(h);
            let after = exits.iter().copied().find(|t| *t > last);
            let follow = from(latch).filter(|_| l.latches.len() == 1).or_else(|| from(h)).or(after).or_else(|| exits.iter().next().copied());
            if let Some(l) = self.loops.get_mut(&h) {
                l.follow = follow;
            }
        }
    }

    /// Write blocks from `at` until one of the stops; which one it was, if any.
    fn walk(&mut self, mut at: Option<usize>, around: &Around, out: &mut Vec<Stmt>) -> Option<usize> {
        while let Some(b) = at {
            if around.stops.contains(&b) {
                return Some(b);
            }
            if around.out == Some(b) {
                out.push(Stmt::Break);
                return None;
            }
            if around.next == Some(b) {
                out.push(Stmt::Continue);
                return None;
            }
            // A jump to what's written nowhere has the function refused.
            if self.budget == 0 {
                out.push(Stmt::Goto(self.b[b].start));
                return None;
            }
            self.budget -= 1;
            if self.done.contains(&b) || around.far.contains(&b) {
                // A short way out is written again; anything else is jumped to.
                if let Out::Return(e) = &self.b[b].out
                    && self.b[b].body.len() <= 2
                {
                    out.extend(self.b[b].body.iter().cloned());
                    out.push(Stmt::Return(e.clone()));
                    return None;
                }
                // The same ending again, which the compiler makes one of; or nothing on the way there.
                let same = if self.shares { 3 } else { 0 };
                if self.together
                    && self.b[b].body.len() <= same
                    && let Out::To(t) = self.b[b].out
                    && (around.stops.contains(&t) || around.leaves(t))
                    && !self.edges.contains_key(&(b, t))
                {
                    out.extend(self.b[b].body.iter().cloned());
                    at = Some(t);
                    continue;
                }
                self.wanted.insert(self.b[b].start);
                out.push(Stmt::Goto(self.b[b].start));
                return None;
            }
            if self.loops.contains_key(&b) && around.header != Some(b) {
                at = self.a_loop(b, around, out);
                continue;
            }
            self.done.insert(b);
            out.push(Stmt::Label(self.b[b].start));
            out.extend(self.b[b].body.clone());
            at = self.after(b, around, out);
        }
        None
    }

    /// Write how a block ends; the block to go on with.
    fn after(&mut self, b: usize, around: &Around, out: &mut Vec<Stmt>) -> Option<usize> {
        match self.b[b].out.clone() {
            Out::To(t) => Some(t),
            Out::Return(e) => {
                out.push(Stmt::Return(e));
                None
            }
            Out::Stop => None,
            Out::If(c, yes, no) => self.branch(b, c, (yes, no), around, out),
            Out::Switch(v, to) => self.a_switch(b, &v, &to, None, around, out),
            Out::Pick(v, to, default) => {
                let mut cases: BTreeMap<usize, Vec<i64>> = BTreeMap::new();
                for (n, t) in to {
                    cases.entry(t).or_default().push(n);
                }
                self.cases(b, v, cases, Some(default), around, out)
            }
        }
    }

    /// A `return` that may well have been written more than once.
    fn cheap(&self, j: usize) -> bool {
        let Out::Return(e) = &self.b[j].out else { return false };
        let mut calls = false;
        e.iter().for_each(|e| e.each(&mut |x| calls |= matches!(x, Expr::Call(_))));
        !calls && self.b[j].body.len() <= 2
    }

    fn edge(&self, a: usize, b: usize) -> Vec<Stmt> {
        self.edges.get(&(a, b)).cloned().unwrap_or_default()
    }

    /// Whether each way is one instruction done on a condition, one after the other, from a compiler
    /// that writes the `else` first; and then where both go on, if they do.
    fn both_done_on_a_condition(&self, b: usize, yes: usize, no: usize) -> Option<Option<usize>> {
        let on = |a: u32| self.p.image.u32(a).map(|w| w >> 28).filter(|c| *c < 14);
        let (x, y) = (self.b.get(no)?, self.b.get(yes)?);
        let (p, q) = (on(x.start)?, on(y.start)?);
        let alone = x.preds == [b] && y.preds == [b] && !self.done.contains(&no) && !self.done.contains(&yes);
        if !self.elses_first || !alone || y.start != x.start + 4 || p ^ q != 1 || on(y.start + 4).is_some_and(|c| c == p || c == q) {
            return None;
        }
        self.both_go(x, y)
    }

    /// Where both ways lead to a `return` of their own, one instruction each on opposite conditions, one
    /// after the other: whether the first of them is where `yes` leads. The first is the source's first.
    fn first_returned(&self, c: &Expr, yes: usize, no: usize) -> Option<bool> {
        if !self.elses_first {
            return None;
        }
        let last = |mut k: usize| {
            let mut steps = 0;
            while let Out::To(t) = self.b[k].out {
                if self.done.contains(&k) || self.b[k].preds.len() != 1 || self.loops.contains_key(&k) || steps > 20 {
                    return None;
                }
                (k, steps) = (t, steps + 1);
            }
            let own = matches!(self.b[k].out, Out::Return(_)) && self.b[k].preds.len() == 1 && !self.done.contains(&k);
            own.then_some((k, steps))
        };
        let ((x, m), (y, n)) = (last(yes)?, last(no)?);
        let (p, q) = (self.b[x].start, self.b[y].start);
        let on = |a: u32| self.p.image.u32(a).map(|w| w >> 28).filter(|c| *c < 14);
        if m + n == 0 || p.abs_diff(q) != 4 || on(p)? ^ on(q)? != 1 {
            return None;
        }
        // Given back after the other, the number the test was for would still be there and not be set.
        let gives = |k: usize, x: &Expr| matches!(&self.b[k].out, Out::Return(Some(e)) if e == x);
        match c {
            Expr::Bin(Bin::Eq, a, k) if matches!(**a, Expr::Var(_)) && gives(x, k) => Some(true),
            Expr::Bin(Bin::Ne, a, k) if matches!(**a, Expr::Var(_)) && gives(y, k) => Some(false),
            _ => Some(p < q),
        }
    }

    /// Whether several instructions are done on a condition and leave, and then one on the opposite:
    /// where there's more than one the source's `if` comes first.
    fn first_is_longer(&self, b: usize, yes: usize, no: usize) -> Option<Option<usize>> {
        let on = |a: u32| self.p.image.u32(a).map(|w| w >> 28).filter(|c| *c < 14);
        let (x, y) = (self.b.get(no)?, self.b.get(yes)?);
        let (p, q) = (on(x.start)?, on(y.start)?);
        let alone = x.preds == [b] && y.preds == [b] && !self.done.contains(&no) && !self.done.contains(&yes);
        let run = y.start > x.start + 4 && (x.start..y.start).step_by(4).all(|a| on(a) == Some(p));
        if !self.elses_first || !alone || !run || p ^ q != 1 {
            return None;
        }
        self.both_go(x, y)
    }

    /// Where two ways go on together, if they do; none when only one of them leaves.
    fn both_go(&self, x: &Piece, y: &Piece) -> Option<Option<usize>> {
        match (&x.out, &y.out) {
            (Out::Return(_), Out::Return(_)) => Some(None),
            (Out::To(s), Out::To(t)) if s == t => Some(Some(*t)),
            _ => None,
        }
    }

    /// A branch to `yes`, falling through to `no`.
    fn branch(&mut self, b: usize, c: Expr, (yes, no): (usize, usize), around: &Around, out: &mut Vec<Stmt>) -> Option<usize> {
        // A bounds check before a jump table.
        if let Out::Switch(v, to) = self.b[no].out.clone()
            && self.b[no].preds == [b]
            && self.b[no].body.is_empty()
            && !self.done.contains(&no)
        {
            self.done.insert(no);
            return self.a_switch(b, &v, &to, Some((c, yes)), around, out);
        }
        if let Some(t) = self.both_done_on_a_condition(b, yes, no) {
            let (mut first, mut second) = (self.edge(b, no), self.edge(b, yes));
            let inner = around.until(t);
            self.walk(Some(no), &inner, &mut first);
            self.walk(Some(yes), &inner, &mut second);
            if ends(&second) {
                out.push(Stmt::If(c, second, Vec::new()));
                out.extend(first);
            } else {
                out.push(Stmt::If(c, second, first));
            }
            return t;
        }
        if let Some(yes_first) = self.first_returned(&c, yes, no) {
            let sides = if yes_first { (c, yes, no) } else { (c.opposite(), no, yes) };
            let (mut first, mut second) = (self.edge(b, sides.1), self.edge(b, sides.2));
            self.walk(Some(sides.1), around, &mut first);
            self.walk(Some(sides.2), around, &mut second);
            if ends(&first) {
                out.push(Stmt::If(sides.0, first, Vec::new()));
                out.extend(second);
            } else {
                out.push(Stmt::If(sides.0, first, second));
            }
            return None;
        }
        if let Some(t) = self.first_is_longer(b, yes, no) {
            let (mut first, mut second) = (self.edge(b, no), self.edge(b, yes));
            let inner = around.until(t);
            self.walk(Some(no), &inner, &mut first);
            self.walk(Some(yes), &inner, &mut second);
            if ends(&first) {
                out.push(Stmt::If(c.opposite(), first, Vec::new()));
                out.extend(second);
            } else {
                out.push(Stmt::If(c.opposite(), first, second));
            }
            return t;
        }
        let (mut first, mut second) = (self.edge(b, no), self.edge(b, yes));
        // The way out that tests before this one go to as well ([`Self::like`]) is written here.
        let own = self.b[no].start;
        if self.wanted.contains(&own) && first.is_empty() && self.b[no].preds == [b] && !self.done.contains(&no) {
            let written = self.way_out(no).map(|(body, e)| (body.to_vec(), e.clone()));
            if let Some((body, e)) = written {
                self.done.insert(no);
                let list = [vec![Stmt::Label(own)], body, vec![Stmt::Return(Some(e))]].concat();
                out.push(Stmt::If(c.opposite(), list, Vec::new()));
                out.extend(second);
                return Some(yes);
            }
        }
        // `continue` or `break` by itself is a jump of its own.
        if self.plain
            && first.is_empty()
            && second.is_empty()
            && self.b[no].body.is_empty()
            && self.b[no].preds == [b]
            && matches!(self.b[no].out, Out::To(t) if around.leaves(t) && t != yes && !self.edges.contains_key(&(no, t)))
        {
            self.walk(Some(no), around, &mut first);
            out.push(Stmt::If(c.opposite(), first, Vec::new()));
            return Some(yes);
        }
        // A `return` in the middle of what's only reached when it isn't taken was written there.
        let short = |j: usize| self.cheap(j) && self.b[j].preds.len() > 1;
        let straight =
            matches!(self.b[no].out, Out::To(t) if t == yes) || matches!((&self.b[no].out, &self.b[yes].out), (Out::Return(x), Out::Return(y)) if x == y);
        let more =
            |k: usize| !(matches!(self.b[k].out, Out::Return(_)) && self.b[k].body.is_empty()) && self.b[k].start > self.b[yes].start && self.dominates(no, k);
        // Linked, a loop between them ends in it too: that's the end of the function, not one of these.
        let looped = || self.loops.values().any(|l| l.blocks.iter().any(|k| b < *k && *k < yes));
        // Nor is the only one like it, when other code runs into it.
        let another = || self.b.iter().enumerate().any(|(k, x)| k != yes && matches!((&x.out, &self.b[yes].out), (Out::Return(x), Out::Return(y)) if x == y));
        let run_into = || yes > 0 && matches!(self.b[yes - 1].out, Out::To(t) if t == yes) && !another();
        let linked = self.p.visual && !self.p.object && !looped() && !run_into();
        if (self.together || linked) && short(yes) && !straight && !around.leaves(no) && !around.stops.contains(&no) && (yes + 1..self.b.len()).any(more) {
            second.extend(self.b[yes].body.iter().cloned());
            if let Out::Return(e) = &self.b[yes].out {
                second.push(Stmt::Return(e.clone()));
            }
            out.push(Stmt::If(c, second, Vec::new()));
            out.extend(first);
            return Some(no);
        }
        // A number several ways give back before the rest of the code was a `return` on each.
        if self.elses_first {
            let early = |r: usize, on: usize| {
                let after = |k: usize| {
                    let bare = matches!(self.b[k].out, Out::Return(_)) && self.b[k].body.is_empty();
                    !bare && self.b[k].start > self.b[r].start && (k == on || self.dominates(on, k))
                };
                let number = matches!(self.b[r].out, Out::Return(Some(Expr::Num(..)) | None)) && self.b[r].body.is_empty();
                number && self.b[r].preds.len() > 1 && !around.stops.contains(&on) && !around.leaves(on) && (0..self.b.len()).any(after)
            };
            let side = if early(yes, no) { Some((yes, no, true)) } else { early(no, yes).then_some((no, yes, false)) };
            if let Some((r, on, taken)) = side
                && let Out::Return(e) = self.b[r].out.clone()
            {
                let (mut own, rest) = if taken { (second, first) } else { (first, second) };
                own.push(Stmt::Return(e));
                out.push(Stmt::If(if taken { c } else { c.opposite() }, own, Vec::new()));
                out.extend(rest);
                return Some(on);
            }
        }
        // Tests that go to a way out like one written further on, which only the last falls into, were
        // one condition with that.
        if self.together
            && self.shares
            && first.is_empty()
            && second.is_empty()
            && let Some(own) = self.like(b, no, yes)
        {
            self.wanted.insert(self.b[own].start);
            out.push(Stmt::If(c, vec![Stmt::Goto(self.b[own].start)], Vec::new()));
            return Some(no);
        }
        // One that also ends this list is reached by saying nothing, which is no way out.
        let leaves = |t: usize| around.leaves(t) && !around.stops.contains(&t);
        if leaves(yes) && !leaves(no) {
            self.walk(Some(yes), around, &mut second);
            out.push(Stmt::If(c, second, Vec::new()));
            out.extend(first);
            return Some(no);
        }
        if leaves(no) {
            self.walk(Some(no), around, &mut first);
            out.push(Stmt::If(c.opposite(), first, Vec::new()));
            out.extend(second);
            return Some(yes);
        }
        if self.outward && self.turns_out(b, (yes, no), around) {
            self.walk(Some(yes), &Around::default(), &mut second);
            out.push(Stmt::If(c, second, Vec::new()));
            out.extend(first);
            return Some(no);
        }
        let inside = around.header.and_then(|h| self.loops.get(&h)).cloned();
        let join = self.joins[b].filter(|j| inside.as_ref().is_none_or(|l| l.blocks.contains(j))).or_else(|| self.later_join(b, inside.as_ref()));
        // Where one way goes on with the other's code from inside too, the rest of it `return`s.
        let short = |j: &usize| self.cheap(*j) && self.b[*j].preds.len() > 1;
        let shared =
            self.together && join.as_ref().is_some_and(short) && join != Some(yes) && self.b[yes].preds.iter().any(|p| *p != b && self.dominates(no, *p));
        let mut inner = around.until(join.filter(|j| !shared && around.short != Some(*j)).into_iter().chain([yes]));
        if shared {
            inner.short = join;
            // It's written here, not left to whoever stops at it.
            inner.stops.retain(|s| Some(*s) != join);
        }
        let end = self.walk(Some(no), &inner, &mut first);
        // What comes after a way that returns was its `else`: the jump past that is still there.
        if end.is_none() && ends(&first) && !self.elses.is_empty() {
            let past = (no..yes).rev().find_map(|k| self.elses.get(&k)).and_then(|a| (0..self.b.len()).find(|k| self.b[*k].start == *a));
            if let Some(past) = past.filter(|p| *p > yes || matches!(self.b[*p].out, Out::Return(_))) {
                let on = self.walk(Some(yes), &around.until([past]), &mut second);
                out.push(Stmt::If(c.opposite(), first, second));
                return on;
            }
        }
        if end.is_none() || end == Some(yes) {
            if first.is_empty() && second.is_empty() {
                out.push(Stmt::Do(c));
            } else if first.is_empty() {
                out.push(Stmt::If(c, second, Vec::new()));
            } else if second.is_empty() || ends(&first) {
                out.push(Stmt::If(c.opposite(), first, Vec::new()));
                out.extend(second);
            } else {
                out.push(Stmt::If(c.opposite(), first, second));
            }
            return Some(yes);
        }
        let other = self.walk(Some(yes), &around.until(end), &mut second);
        if let Some(o) = other.filter(|o| Some(*o) != end) {
            self.wanted.insert(self.b[o].start);
            second.push(Stmt::Goto(self.b[o].start));
        }
        if first.is_empty() {
            out.push(Stmt::If(c, second, Vec::new()));
        } else {
            out.push(Stmt::If(c.opposite(), first, second));
        }
        end
    }

    /// What a block does and gives back that only leaves the function, by itself or by the one place all
    /// ways out with the same result go to.
    fn way_out(&self, k: usize) -> Option<(&[Stmt], &Expr)> {
        let x = &self.b[k];
        let end = match x.out {
            Out::To(t) if x.body.is_empty() && !self.edges.contains_key(&(k, t)) => t,
            _ => k,
        };
        let Out::Return(Some(e)) = &self.b[end].out else { return None };
        self.cheap(end).then_some((self.b[end].body.as_slice(), e))
    }

    /// The first way out from `no` on that's the same as `yes`, and that a test falls into.
    fn like(&self, b: usize, no: usize, yes: usize) -> Option<usize> {
        let given = self.way_out(yes)?;
        (b + 1..yes).find(|k| {
            let x = &self.b[*k];
            let falls = |p: &usize| matches!(self.b[*p].out, Out::If(_, y, n) if n == *k && y != *k);
            self.way_out(*k) == Some(given)
                && matches!(x.preds.as_slice(), [p] if falls(p))
                && !self.done.contains(k)
                && self.dominates(no, *k)
                && !self.edges.contains_key(&(x.preds[0], *k))
        })
    }

    /// Whether a branch goes to a way out of its own, and the other way ends in one too that says more
    /// than which value it is.
    fn turns_out(&self, b: usize, (yes, no): (usize, usize), around: &Around) -> bool {
        let bare = matches!(self.b[no].out, Out::Return(None | Some(Expr::Var(_) | Expr::Num(..)))) && self.b[no].body.is_empty();
        let own = matches!(self.b[yes].out, Out::Return(_)) && self.b[yes].preds == [b] && !around.stops.contains(&yes) && !self.done.contains(&yes);
        let short = matches!(self.b[yes].out, Out::Return(Some(Expr::Var(_) | Expr::Num(..)))) && self.b[yes].body.is_empty();
        // Compilers that guess which way is taken put calls out of the way.
        let mut calls = false;
        each_expr(&self.b[yes].body, &mut |e| calls |= matches!(e, Expr::Call(_)));
        if let Out::Return(Some(e)) = &self.b[yes].out {
            e.each(&mut |e| calls |= matches!(e, Expr::Call(_)));
        }
        let long = !self.b[no].body.is_empty() || !matches!(self.b[no].out, Out::Return(_));
        !bare && own && !(self.short && (short && long || calls)) && self.returns(no)
    }

    /// Whether a block goes straight to a way out.
    fn returns(&self, mut b: usize) -> bool {
        for _ in 0..self.b.len() {
            match self.b[b].out {
                Out::To(t) => b = t,
                Out::Return(_) => return true,
                _ => return false,
            }
        }
        false
    }

    fn a_loop(&mut self, h: usize, around: &Around, out: &mut Vec<Stmt>) -> Option<usize> {
        let l = self.loops[&h].clone();
        let follow = l.follow;
        let latch = l.latches[0];
        // Tested at the end.
        if l.latches.len() == 1
            && let Out::If(c, yes, no) = self.b[latch].out.clone()
            && (yes == h || no == h)
            && (Some(yes) == follow || Some(no) == follow)
        {
            let c = if yes == h { c } else { c.opposite() };
            let mut body = Vec::new();
            if latch != h {
                // What's done on the way back would be left out by a `continue`.
                let bare = self.edge(latch, h).is_empty() || !(self.together || self.p.visual || self.p.wide);
                let next = (bare && self.b[latch].body.is_empty()).then_some(latch);
                let mut inner = around.inside(next, follow, Some(h));
                if next.is_none() {
                    inner.stops.push(latch);
                }
                self.walk(Some(h), &inner, &mut body);
            }
            if self.done.insert(latch) {
                body.push(Stmt::Label(self.b[latch].start));
                body.extend(self.b[latch].body.clone());
            }
            while let Some(at) = match body.as_slice() {
                [.., Stmt::Continue] => Some(body.len() - 1),
                [.., Stmt::Continue, Stmt::Label(_)] => Some(body.len() - 2),
                _ => None,
            } {
                body.remove(at);
            }
            let back = self.edge(latch, h);
            let away = follow.map(|f| self.edge(latch, f)).unwrap_or_default();
            if back.is_empty() {
                out.push(Stmt::Loop(Loop::Do, c, body));
                out.extend(away);
            } else {
                let mut stop = away;
                stop.push(Stmt::Break);
                body.push(Stmt::If(c.opposite(), stop, Vec::new()));
                body.extend(back);
                out.push(Stmt::Loop(Loop::Forever, Expr::num(1), body));
            }
            return follow;
        }
        // What's done after each time is put before the test where nothing was optimised.
        let step = (self.p.kept
            && l.latches.len() == 1
            && latch < h
            && matches!(self.b[latch].out, Out::To(_))
            && plain(&self.b[latch].body)
            && self.edge(latch, h).is_empty())
        .then_some(latch);
        let inner = around.inside(step.or(Some(h)), follow, Some(h));
        self.done.insert(h);
        out.push(Stmt::Label(self.b[h].start));
        let mut body = Vec::new();
        // Tested at the start.
        if let Out::If(c, yes, no) = self.b[h].out.clone()
            && self.b[h].body.is_empty()
            && (Some(yes) == follow || Some(no) == follow)
            && self.edge(h, yes).is_empty()
            && self.edge(h, no).is_empty()
        {
            let (c, into) = if Some(yes) == follow { (c.opposite(), no) } else { (c, yes) };
            self.walk(Some(into), &inner, &mut body);
            if matches!(body.last(), Some(Stmt::Continue)) {
                body.pop();
            }
            let mut kind = Loop::While;
            if let Some(k) = step.filter(|k| self.done.insert(*k)) {
                let after = self.b[k].body.clone();
                kind = Loop::For(after.len());
                body.extend(after);
            }
            // Where nothing moves blocks, a `for` has its step before its test.
            let step = &self.b[latch].body;
            let [at, first] = [h, into].map(|k| self.b[k].start);
            let before = self.p.image.short
                && l.latches.len() == 1
                && latch != into
                && self.b[latch].start < at
                && at < first
                && !step.is_empty()
                && step.iter().all(|s| matches!(s, Stmt::Set(..)))
                && body.ends_with(step);
            // The test comes first in the code, where the compiler puts one after.
            if self.tests_last && at < first && self.b[latch].start > at {
                body.insert(0, Stmt::If(c.opposite(), vec![Stmt::Break], Vec::new()));
                out.push(Stmt::Loop(Loop::Forever, Expr::num(1), body));
                return follow;
            }
            if before {
                kind = Loop::For(step.len());
            }
            out.push(Stmt::Loop(kind, c, body));
            return follow;
        }
        let inner = if step.is_some() { around.inside(Some(h), follow, Some(h)) } else { inner };
        body.extend(self.b[h].body.clone());
        let at = self.after(h, &inner, &mut body);
        self.walk(at, &inner, &mut body);
        if matches!(body.last(), Some(Stmt::Continue)) {
            body.pop();
        }
        out.push(Stmt::Loop(Loop::Forever, Expr::num(1), body));
        follow
    }

    fn a_switch(&mut self, b: usize, v: &Expr, to: &[usize], bound: Option<(Expr, usize)>, around: &Around, out: &mut Vec<Stmt>) -> Option<usize> {
        // The value itself, whatever was taken off it, and a table of which case each number is.
        let (value, base, index) = selector(v);
        let count = bound.as_ref().and_then(|(c, _)| limit(c)).map_or(to.len() as i64, |n| n + 1);
        let mut cases: BTreeMap<usize, Vec<i64>> = BTreeMap::new();
        for n in 0..count.min(1024) {
            let k = match index {
                Some(t) => self.p.image.read(t.wrapping_add(n as u32), 1).map_or(0, |x| x[0] as usize),
                None => n as usize,
            };
            if let Some(t) = to.get(k) {
                cases.entry(*t).or_default().push(n + base);
            }
        }
        let default = bound.map(|b| b.1);
        let mut edges = Vec::new();
        if let Some(d) = default
            && let Some(own) = cases.remove(&d)
        {
            // The first and the last number of a table are cases. One that goes where the rest does
            // left the function: compilers for DOS drop those that only leave the choice.
            let ends = self.p.image.short && self.b[d].body.is_empty() && matches!(self.b[d].out, Out::Return(None));
            edges = own.into_iter().filter(|n| ends && (*n == base || *n == base + count - 1)).collect();
        }
        let join = self.cases(b, value, cases, default, around, out);
        if !edges.is_empty()
            && let Some(Stmt::Switch(_, list)) = out.last_mut()
        {
            list.insert(0, Case { values: edges, default: false, body: vec![Stmt::Return(None)] });
        }
        join
    }

    /// Where nothing was optimised, a `switch` puts its value in a place of its own first.
    fn held_switches(&mut self) {
        for b in 0..self.b.len() {
            let Some(Stmt::Store(t, a, e, _)) = self.b[b].body.last() else { continue };
            let Expr::Local(v, 0) = a else { continue };
            let (v, held, value) = (*v, Expr::At(*t, Box::new(a.clone())), e.clone());
            let Some(c) = matches!(self.b[b].out, Out::If(..)).then(|| cases::find(&self.b, b, &held)).flatten() else { continue };
            let all = cases::seen(self.b.iter(), v);
            let own = cases::seen(c.tests.iter().map(|k| &self.b[*k]), v);
            let stores = self.b[b].body.iter().flat_map(Stmt::exprs).filter(|x| *x == a).count();
            if all != own || stores != 1 || c.to.is_empty() {
                continue;
            }
            self.b[b].body.pop();
            self.make_switch(b, value, c);
        }
    }

    fn make_switch(&mut self, b: usize, value: Expr, c: cases::Cases) {
        for t in &c.tests[1..] {
            self.done.insert(*t);
            self.b[*t].out = Out::Stop;
            self.b[*t].preds.clear();
        }
        for t in c.to.keys().chain([&c.other]) {
            self.b[*t].preds.retain(|p| !c.tests.contains(p));
            self.b[*t].preds.push(b);
        }
        self.b[b].out = Out::Pick(value, c.to.iter().flat_map(|(t, l)| l.iter().map(|n| (*n, *t))).collect(), c.other);
    }

    /// Where a `switch`'s cases go on together, when some of them `return` and so nothing comes
    /// after all of them but the function's end.
    fn common(&self, b: usize, cases: &BTreeMap<usize, Vec<i64>>, default: Option<usize>, join: Option<usize>) -> Option<usize> {
        if !self.together || join.is_some_and(|j| !matches!(self.b[j].out, Out::Return(_)) || self.b[j].body.len() > 2) {
            return None;
        }
        let ways = |c: &usize| {
            let p = &self.b[*c].preds;
            // The case in front of `default:` only goes on into it.
            let before = if default == Some(*c) { cases.keys().filter(|t| *t < c).max() } else { None };
            if default == Some(*c) && !cases.keys().any(|t| Some(t) != before && t != c && p.iter().any(|p| self.dominates(*t, *p))) {
                return 0;
            }
            cases.keys().chain(&default).filter(|t| *t != c && p.iter().any(|p| self.dominates(**t, *p))).count()
                + usize::from(p.contains(&b) || default == Some(*c))
        };
        (b + 1..self.b.len())
            .filter(|c| {
                Some(*c) != join
                    && !cases.contains_key(c)
                    && self.dominates(b, *c)
                    && !cases.keys().chain(&default).any(|t| t != c && self.dominates(*t, *c))
                    && !self.done.contains(c)
                    && !self.loops.contains_key(c)
            })
            .map(|c| (ways(&c), c))
            // Where endings are shared, one only a few of them have was each one's own.
            .filter(|(n, _)| *n > 1 && (!self.shares || 2 * n >= cases.len()))
            .max_by_key(|(n, c)| (*n, std::cmp::Reverse(*c)))
            .map(|(_, c)| c)
    }

    /// Write a `switch` whose cases go to these blocks.
    fn cases(
        &mut self,
        b: usize,
        value: Expr,
        cases: BTreeMap<usize, Vec<i64>>,
        default: Option<usize>,
        around: &Around,
        out: &mut Vec<Stmt>,
    ) -> Option<usize> {
        let inside = around.header.and_then(|h| self.loops.get(&h));
        // A test in front of the choice only goes on to it.
        let last = self.joins[b].filter(|j| self.b[*j].preds == [b] && matches!(self.b[*j].out, Out::Switch(..))).unwrap_or(b);
        let join = self.joins[last].filter(|j| inside.is_none_or(|l| l.blocks.contains(j) || Some(*j) == l.follow));
        let join = self.common(b, &cases, default, join).or(join);
        let mut order: Vec<usize> = cases.keys().copied().collect();
        if let Some(d) = default.filter(|d| Some(*d) != join) {
            order.push(d);
            order.sort_unstable();
        }
        let inner = around.inside(around.next.filter(|n| Some(*n) != join), join, around.header);
        let mut list = Vec::new();
        for (k, t) in order.iter().enumerate() {
            let next = order.get(k + 1).copied();
            let mut body = Vec::new();
            self.walk(Some(*t), &inner.until(next), &mut body);
            list.push(Case { values: cases.get(t).cloned().unwrap_or_default(), default: default == Some(*t), body });
        }
        // The same code at two places was one case's: the compiler tests for its numbers apart.
        let mut k = 0;
        while self.together && k < list.len() {
            let (own, plain) = (&list[k].body, matches!(list[k].body.last(), Some(Stmt::Break | Stmt::Return(_))));
            // Nothing else goes there.
            let alone = |s: &Stmt| !matches!(s, Stmt::Label(l) if self.b.iter().any(|x| x.start == *l && x.preds.len() > 1));
            let first = if plain && own.iter().all(alone) { list[..k].iter().position(|c| written(&c.body) == written(own)) } else { None };
            match first {
                Some(j) => {
                    let gone = list.remove(k);
                    list[j].values.extend(gone.values);
                    list[j].values.sort_unstable();
                    list[j].default |= gone.default;
                }
                None => k += 1,
            }
        }
        let on = !all_leave(&list);
        out.push(Stmt::Switch(value, list));
        join.filter(|_| on)
    }
}

/// Whether statements can stand between a `for`'s parentheses.
fn plain(b: &[Stmt]) -> bool {
    b.iter().all(|s| matches!(s, Stmt::Set(..) | Stmt::Store(..) | Stmt::Do(_)))
}

/// Where an expression reads a place, if it's the first thing it does.
fn first_read<'e>(e: &'e mut Expr, to: &Expr) -> Option<&'e mut Expr> {
    if e == to {
        return Some(e);
    }
    match e {
        Expr::Bin(_, a, _) | Expr::Un(_, a) | Expr::Cast(_, a) | Expr::At(_, a) => first_read(a, to),
        Expr::Assign(_, x) => first_read(x, to),
        _ => None,
    }
}

/// Statements without the marks where blocks start.
fn written(b: &[Stmt]) -> Vec<&Stmt> {
    b.iter().filter(|s| !matches!(s, Stmt::Label(_))).collect()
}

/// `x - base`, or a byte table's entry for it.
fn selector(v: &Expr) -> (Expr, i64, Option<u32>) {
    match v {
        Expr::At(Ty::Int(1, _), a) => {
            if let Expr::Bin(Bin::Add, x, t) = &**a {
                let t = match &**t {
                    Expr::Global(t) => Some(*t),
                    // A small one is a field's place.
                    Expr::Num(t, _) if *t >= 0x10000 => Some(*t as u32),
                    _ => None,
                };
                if t.is_some() {
                    let (x, base, _) = selector(x);
                    return (x, base, t);
                }
            }
            (v.clone(), 0, None)
        }
        Expr::Bin(o @ (Bin::Add | Bin::Sub), x, c) => match &**c {
            Expr::Num(c, _) => ((**x).clone(), if *o == Bin::Add { -c } else { *c }, None),
            _ => (v.clone(), 0, None),
        },
        v => (v.clone(), 0, None),
    }
}

/// `n` in `!(x <= n)`.
fn limit(c: &Expr) -> Option<i64> {
    match c {
        Expr::Bin(Bin::Gt, _, n) => match &**n {
            Expr::Num(n, _) => Some(*n),
            _ => None,
        },
        _ => None,
    }
}

/// Whether every case of a `switch` leaves some other way than to what comes after it.
fn all_leave(list: &[Case]) -> bool {
    fn breaks(b: &[Stmt]) -> bool {
        b.iter().any(|s| match s {
            Stmt::Break => true,
            Stmt::If(_, a, b) => breaks(a) || breaks(b),
            _ => false,
        })
    }
    let last = |b: &[Stmt]| b.is_empty() || ends(b);
    list.iter().any(|c| c.default) && list.iter().all(|c| last(&c.body) && !breaks(&c.body)) && list.last().is_some_and(|c| !c.body.is_empty())
}

/// Whether nothing after these statements runs.
pub fn ends(b: &[Stmt]) -> bool {
    match b.last() {
        Some(Stmt::Return(_) | Stmt::Goto(_) | Stmt::Break | Stmt::Continue) => true,
        Some(Stmt::If(_, a, b)) => !b.is_empty() && ends(a) && ends(b),
        _ => false,
    }
}

/// Marks the way out of a loop's test that puts something in a variable first: [`crate::short::tidy`]
/// writes it in the test, once nothing else has to know of that.
pub const TEST: u32 = u32::MAX;

/// Mark loops whose test, after its body, first puts something in a variable: `while ((c = f()) != 0)`.
fn mark_tests(out: &mut Vec<Stmt>) {
    let label = |b: &[Stmt]| b.iter().find_map(|x| if let Stmt::Label(l) = x { Some(*l) } else { None });
    each_body_mut(out, &mut |b| {
        for s in b {
            let Stmt::Loop(Loop::While | Loop::Forever, _, inner) = s else { continue };
            let at: Vec<usize> = (0..inner.len()).filter(|k| !matches!(inner[*k], Stmt::Label(_))).take(2).collect();
            let [set, test] = at[..] else { continue };
            let after = matches!((label(&inner[..set]), label(&inner[test + 1..])), (Some(own), Some(body)) if body < own);
            if after
                && matches!(inner[set], Stmt::Set(..))
                && let Stmt::If(_, yes, no) = &mut inner[test]
                && no.is_empty()
                && matches!(written(yes)[..], [Stmt::Break])
            {
                yes.push(Stmt::Label(TEST));
            }
        }
    });
}

/// A call on a condition whose way on jumps to what comes next anyway is an expression.
fn asides(out: &mut Vec<Stmt>, hops: &BTreeSet<u32>) {
    each_body_mut(out, &mut |b| {
        for s in b {
            let Stmt::If(c, yes, no) = s else { continue };
            let last = yes.iter().rev().find_map(|x| if let Stmt::Label(l) = x { Some(*l) } else { None });
            let alone = written(yes);
            if let (true, Some(true), [Stmt::Do(e @ Expr::Call(_))]) = (no.is_empty(), last.map(|l| hops.contains(&l)), &alone[..]) {
                *s = Stmt::Do(Expr::Choose(Box::new(c.clone()), Box::new((*e).clone()), Box::new(Expr::num(0))));
            }
        }
    });
}

/// Take out labels nothing jumps to and a bare `return` at the end.
pub fn tidy(out: &mut Vec<Stmt>) {
    let mut used = BTreeSet::new();
    each_stmt(out, &mut |s| {
        if let Stmt::Goto(l) = s {
            used.insert(*l);
        }
    });
    each_body_mut(out, &mut |b| b.retain(|s| !matches!(s, Stmt::Label(l) if *l != TEST && !used.contains(l))));
    if matches!(out.last(), Some(Stmt::Return(None))) {
        out.pop();
    }
}

//! A program of any processor with the compiler that made it: functions written again are compiled,
//! and compared with the original's. What a name in an object stands for is for the caller to say:
//! once a person or a model has named things, names don't hold addresses.

use crate::any::{Any, Near, Written, lifter, mode};
use crate::brought::Brought;
use crate::field::{Form, Order};
use crate::laid::{self, Fix, Laid};
use crate::maker::{Maker, Unit};
use crate::pcode::Lifter;
use crate::{finished, mangled, score};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;

#[derive(Debug)]
pub struct Bench {
    /// The program's file.
    pub bytes: Vec<u8>,
    pub any: Any,
    pub maker: Maker,
    pub flags: Vec<String>,
    pub library: Vec<Brought>,
    /// Where files are put for the compiler, and taken away again.
    work: PathBuf,
    processor: &'static str,
    /// What the program's lifter was set to ([`Lifter::shares`]).
    shares: bool,
}

/// How much of an unnamed constant says which it is.
const SAID: usize = 64;

impl Bench {
    pub fn open(bytes: &[u8], maker: Maker, flags: Vec<String>, library: Vec<Brought>, work: PathBuf) -> Result<Self, String> {
        let laid = finished::read(bytes, &library)?;
        let processor = mode(&laid);
        let l = lifter(processor).ok_or("no processor definition")?;
        let language = maker.language(laid.processor, &flags);
        let any = Any::new(laid.stripped(), maker.convention(), language, &l).ok_or("no calling convention is known for it")?;
        Ok(Self { bytes: bytes.to_vec(), any, maker, flags, library, work, processor, shares: l.shares.get() })
    }

    /// `f` with this thread's lifter: one can't be shared.
    fn lifted<R>(&self, f: impl FnOnce(&Lifter) -> R) -> Option<R> {
        thread_local! {
            static OWN: RefCell<HashMap<(&'static str, bool), Lifter>> = RefCell::default();
        }
        OWN.with(|o| {
            let mut o = o.borrow_mut();
            let key = (self.processor, self.shares);
            if let std::collections::hash_map::Entry::Vacant(v) = o.entry(key) {
                let l = lifter(self.processor)?;
                l.shares.set(self.shares);
                v.insert(l);
            }
            o.get(&key).map(f)
        })
    }

    /// Source for each function.
    pub fn write(&self) -> Result<Vec<Written>, String> {
        let l = lifter(self.processor).ok_or("no processor definition")?;
        l.shares.set(self.shares);
        Ok(self.any.decompile(&l))
    }

    /// The same another way, for those that didn't come out the same.
    pub fn write_again(&self) -> Result<Vec<Written>, String> {
        let l = lifter(self.processor).ok_or("no processor definition")?;
        l.shares.set(self.shares);
        Ok(self.any.other_way(&l))
    }

    /// Each text's object, or what the compiler said.
    pub fn compile(&self, units: &[Unit]) -> Vec<Result<Laid, String>> {
        let read = |b: Vec<u8>| laid::read(&b)?.into_iter().next().ok_or_else(|| "its object is empty".to_string());
        self.maker.compile(units, &self.flags, &self.work).into_iter().map(|m| m.and_then(read)).collect()
    }

    /// `made`, the object of `entry`'s source, with the original's address in each name that stands
    /// for something of the original's.
    pub fn placed(&self, entry: u32, mut made: Laid, find: &dyn Fn(&str) -> Option<u32>) -> Laid {
        let own: Vec<usize> = (0..made.functions.len()).filter(|k| !made.functions[*k].shared && !made.functions[*k].local).collect();
        let only = own.first().filter(|_| own.len() == 1).map(|k| made.functions[*k].name.clone());
        let mut known: HashMap<String, Option<String>> = HashMap::new();
        let mut name = |n: &str, code: bool| -> Option<String> {
            known
                .entry(n.to_string())
                .or_insert_with(|| {
                    if only.as_deref() == Some(n) {
                        return Some(format!("sub_{entry:08x}"));
                    }
                    let spelled = mangled::neutral(n);
                    let spelled = spelled.as_deref().unwrap_or(n);
                    // An import's slot is where its name is.
                    let spelled = spelled.strip_prefix("__imp_").unwrap_or(spelled);
                    if let Some(a) = score::address_in(spelled) {
                        return Some(format!("sub_{a:08x}"));
                    }
                    let at = find(spelled).or_else(|| self.any.address_of(n, None))?;
                    Some(format!("{}_{at:08x}", if code { "sub" } else { "DAT" }))
                })
                .clone()
        };
        for f in &mut made.functions {
            if let Some(n) = name(&f.name, true) {
                f.name = n;
            }
        }
        for x in made.fixes.values_mut() {
            if let Some(n) = x.name.as_deref().and_then(|n| name(n, false)) {
                x.name = Some(n);
            }
        }
        made
    }

    /// Where `entry` is in the object of its source, its names placed.
    pub fn made_of(&self, entry: u32, made: &Laid) -> Option<u32> {
        self.any.made_of(entry, made)
    }

    pub fn near(&self, entry: u32, made: &Laid) -> Option<Near> {
        let at = self.made_of(entry, made)?;
        self.lifted(|l| self.any.compare(entry, made, at, l))?
    }

    /// What tells two objects of a function apart: its code, and what it refers to by where that is
    /// in the original, or by what it holds.
    pub fn print(&self, entry: u32, made: &Laid) -> Option<Vec<u8>> {
        let at = self.made_of(entry, made)?;
        let n = made.extent(at);
        let order = Order { big: made.image.big };
        let mut out = made.image.from(at)?.get(..n as usize)?.to_vec();
        let mut said = Vec::new();
        for (a, x) in made.fixes.range(at..at + n) {
            let k = a - at;
            clear(x, order, &mut out, k as usize);
            said.extend(k.to_le_bytes());
            said.extend(self.stands_for(made, x, at, n));
        }
        out.extend(said);
        Some(out)
    }

    fn stands_for(&self, made: &Laid, x: &Fix, at: u32, n: u32) -> Vec<u8> {
        let named = x.name.as_deref().and_then(|n| self.any.address_of(n, None));
        if let Some(a) = named {
            return a.wrapping_add(x.add as u32).to_le_bytes().to_vec();
        }
        if let Some(n) = made.missing.get(&x.symbol) {
            return format!("{n}+{}", x.add).into_bytes();
        }
        let to = x.to();
        if (at..at + n).contains(&to) {
            return (to - at).to_be_bytes().to_vec();
        }
        let held = made.image.from(to).unwrap_or_default();
        held[..held.len().min(SAID)].to_vec()
    }

    /// The functions called a different number of times than the original calls them: how much oftener
    /// it does.
    pub fn calls_apart(&self, entry: u32, made: &Laid) -> Option<BTreeMap<u32, i32>> {
        let at = self.made_of(entry, made)?;
        let mut out: BTreeMap<u32, i32> = BTreeMap::new();
        for (l, from, by) in [(&self.any.laid, entry, 1), (made, at, -1)] {
            for to in self.lifted(|f| Any::called(l, from, f))?? {
                let place = l.fixes.get(&to.0).filter(|_| by < 0).and_then(|x| self.any.address_of(x.name.as_deref()?, None));
                *out.entry(place.unwrap_or(to.1)).or_default() += by;
            }
        }
        // A name the program has for one of its library's.
        let known = |a: &u32| self.any.program.functions.contains_key(a) || self.any.laid.missing.contains_key(a);
        out.retain(|a, n| *n != 0 && known(a));
        Some(out)
    }

    /// Where each thing an object names is in the original, by the neutral form of its name.
    pub fn names(&self, entry: u32, made: &Laid) -> BTreeMap<String, u32> {
        let mut out = BTreeMap::new();
        let functions = made.functions.iter().map(|f| (f.name.as_str(), Some(entry)));
        let used = made.fixes.values().filter_map(|x| Some((x.name.as_deref()?, None)));
        for (n, there) in functions.chain(used) {
            if let Some(a) = self.any.address_of(n, there) {
                out.entry(mangled::neutral(n).unwrap_or_else(|| n.to_string())).or_insert(a);
            }
        }
        out
    }
}

/// A place a linker fills in, with nothing in it.
fn clear(x: &Fix, order: Order, b: &mut [u8], at: usize) {
    let n = x.form.bytes();
    let halves = matches!(x.form, Form::ThumbCall | Form::Move(true, _));
    match order.get(b, at, n) {
        Some(v) if !halves => _ = order.put(b, at, n, v & !x.form.mask()),
        _ => b.iter_mut().skip(at).take(usize::from(n)).for_each(|b| *b = 0),
    }
}

//! A split's functions compiled by themselves and compared with the original's, without building the
//! program: thousands take minutes, and after a change only what it touches is compiled again. For
//! the programs the decompiler opens (32-bit Windows ones, from Visual C++); others go through
//! [`super::hybrid`].

use super::beside;
pub use super::beside::Verdict;
use super::hybrid::{Declared, Function, Record, address_in_name, compiled_as_cpp, load_record, msvc_qualified, split_is_cpp, static_ones};
use super::{first_pass, small_model, tidy};
use craft_anything_decompile::compiler::{Failure, Header, Unit};
use craft_anything_decompile::image::Image;
use craft_anything_decompile::object::{Compiled, Object, Refers};
use craft_anything_decompile::split::Split;
use craft_anything_decompile::{fractions, join, score, things, whole};
use craft_anything_evidence::{ToolError, sha256_hex};
use craft_anything_platform::sync::Mutex;
use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, PoisonError};

/// What a function's source came to: its object, with the original's address in each name that
/// stands for something of the original's, or what the compiler said.
type Came = Result<Arc<Object>, String>;

/// How a function compares.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Graded {
    pub matched: u64,
    pub out_of: u64,
    pub exact: bool,
    /// Instructions the same to their registers.
    pub strict: u64,
    /// A print of its instructions and what they refer to.
    pub print: String,
}

pub struct Light {
    folder: PathBuf,
    split: Split,
    /// Functions whose compiler passed them arguments in registers it chose.
    chosen: BTreeSet<u64>,
    /// By a function and everything it's compiled from.
    kept: Mutex<HashMap<(u64, String), Came>>,
    /// By a function and its print: whether it does what the original's does.
    behaved: Mutex<HashMap<(u64, String), (Verdict, String)>>,
}

impl std::fmt::Debug for Light {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Light({})", self.folder.display())
    }
}

/// How a line that stands for a function's assembly starts.
const ASM_LINE: &str = "INCLUDE_ASM(";

/// Which of the original's things the names in a split's source stand for.
struct Places {
    names: HashMap<String, u32>,
    /// Constructors and destructors, by their class: what they take may be written otherwise now.
    of_class: HashMap<(String, char), u32>,
    functions: HashMap<String, u32>,
    /// Where each name is, whatever its class and types, if that is one place.
    only: HashMap<String, Option<u32>>,
}

impl Places {
    fn of(rec: &Record) -> Self {
        let short = |a: u64| u32::try_from(a).ok();
        let names: HashMap<String, u32> = rec.symbols.iter().filter(|s| !s.0.starts_with('$')).filter_map(|(n, a)| Some((n.clone(), short(*a)?))).collect();
        let mut of_class = HashMap::new();
        for (n, a) in &names {
            if let Some(k) = Self::end_of(n) {
                of_class.entry(k).or_insert(*a);
            }
        }
        let functions = rec
            .functions
            .iter()
            .filter_map(|f| {
                let name = msvc_qualified(&f.symbol).unwrap_or_else(|| f.symbol.clone());
                Some((name.rsplit("::").next()?.to_string(), short(f.entry)?))
            })
            .collect();
        let mut only: HashMap<String, Option<u32>> = HashMap::new();
        for (n, a) in &names {
            let Some(own) = Self::own_name(n) else { continue };
            only.entry(own.to_string()).and_modify(|x| *x = x.filter(|x| x == a)).or_insert(Some(*a));
        }
        Self { names, of_class, functions, only }
    }

    /// What a name is without its class and its types, where a person gave it.
    fn own_name(name: &str) -> Option<&str> {
        let own = name.strip_prefix('?').unwrap_or(name).split('@').next()?;
        (!own.is_empty() && !own.starts_with('?')).then_some(own)
    }

    /// The class a constructor's or a destructor's name says, and which it is.
    fn end_of(name: &str) -> Option<(String, char)> {
        let rest = name.strip_prefix("??")?;
        let kind = rest.chars().next().filter(|c| matches!(c, '0' | '1'))?;
        Some((rest[1..].split('@').next()?.to_string(), kind))
    }

    fn find(&self, name: &str) -> Option<u32> {
        if score::address_in(name).is_some() || name.starts_with("??_") || name.starts_with("__imp_") {
            return None;
        }
        let plain = name.trim_start_matches(['_', '@']).split('@').next().unwrap_or(name);
        let class = || {
            let (class, kind) = Self::end_of(name)?;
            let own = if kind == '0' { class.clone() } else { format!("~{class}") };
            self.of_class.get(&(class, kind)).or_else(|| self.functions.get(&own)).copied()
        };
        let member = || self.functions.get(name.strip_prefix('?')?.split('@').next()?).copied();
        self.names
            .get(name)
            .copied()
            .or_else(class)
            .or_else(member)
            // Said with other types than it was first: by what it's called, where that's one place.
            .or_else(|| self.only.get(Self::own_name(name).filter(|_| name.starts_with('?'))?).copied().flatten())
            .or_else(|| if name.starts_with('?') { None } else { self.functions.get(plain).or_else(|| self.names.get(plain)).copied() })
    }
}

/// `f` on threads with room for what big functions need, that leave the computer some processors.
fn deep<R: Send>(f: impl FnOnce() -> R + Send) -> R {
    static POOL: OnceLock<Option<rayon::ThreadPool>> = OnceLock::new();
    let pool = POOL.get_or_init(|| {
        let most = std::thread::available_parallelism().map_or(4, |n| n.get() * 5 / 8).max(1);
        rayon::ThreadPoolBuilder::new().num_threads(most).stack_size(64 << 20).build().ok()
    });
    match pool {
        Some(p) => p.install(f),
        None => f(),
    }
}

/// Objects held before [`Light::forget_tries`] lets go of them.
const MOST_KEPT: usize = 20_000;

/// A split's record and declarations as they are, read once for many trials.
pub struct Now {
    rec: Record,
    declared: Declared,
    places: Places,
    /// What the whole program shares, read by the compiler once; None when it has mistakes in it.
    header: Option<Header>,
    /// The mistakes the compiler finds in it, each with the line it's about.
    pub mistakes: Vec<String>,
}

impl std::fmt::Debug for Now {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Now({} functions)", self.rec.functions.len())
    }
}

impl Now {
    /// The declarations `text` uses, and what those use.
    pub fn declared(&self, text: &str) -> String {
        self.declared.used_by(text)
    }

    /// The compiler that makes the program, with its version: `msvc 13.00.9466`.
    pub fn compiler(&self) -> String {
        let c = &self.rec.compiler;
        format!("{} {}", c.family, c.version.as_deref().unwrap_or_default()).trim().to_string()
    }

    /// What someone who reads `text` needs of the declarations, in at most so many bytes.
    pub fn shown_for(&self, text: &str, most: usize) -> String {
        self.declared.shown_for(text, most)
    }
}

impl Light {
    /// None for a split that has to be built to be compared.
    pub fn open(folder: &Path) -> Option<Self> {
        let rec = load_record(folder).ok()??;
        if rec.compiler.family != "msvc" || rec.compiler.runs_in != "host" {
            return None;
        }
        let split = deep(|| Split::open(folder)).ok()?;
        let whole = Record { functions: rec.functions.iter().map(|f| Function { source: String::new(), ..f.clone() }).collect(), ..rec };
        let chosen = static_ones(folder, &whole).into_keys().collect();
        Some(Self { folder: folder.to_path_buf(), split, chosen, kept: Mutex::default(), behaved: Mutex::default() })
    }

    pub fn folder(&self) -> &Path {
        &self.folder
    }

    pub fn split(&self) -> &Split {
        &self.split
    }

    pub fn now(&self) -> Result<Now, ToolError> {
        let rec = load_record(&self.folder)?.ok_or_else(|| ToolError::invalid("There's no hybrid build yet (native_reasm_hybrid)."))?;
        let declared = Declared::open(&self.folder);
        let first = std::path::absolute(self.folder.join(small_model::HEADER)).unwrap_or_default();
        let (header, mistakes) = if !first.is_file() {
            (None, Vec::new())
        } else {
            match self.split.compiler.header(&format!("#include \"{}\"\n", first.display())) {
                Ok(h) => (Some(h), Vec::new()),
                Err(f) => {
                    let line = |n: u32, m: &str| {
                        let text = std::fs::read_to_string(first.with_file_name(m.split(':').next().unwrap_or_default())).unwrap_or_default();
                        text.lines().nth((n as usize).saturating_sub(1)).unwrap_or_default().trim().to_string()
                    };
                    (None, f.errors.iter().map(|(n, m)| format!("{m}: {}", line(*n, m))).collect())
                }
            }
        };
        Ok(Now { places: Places::of(&rec), declared, rec, header, mistakes })
    }

    /// Everything each function built from source is compiled from, or only those of `tried`, each
    /// with that definition in place of its own.
    fn units(&self, now: &Now, tried: Option<&[(u64, String)]>) -> Vec<(u32, String, bool, Unit)> {
        let (rec, declared) = (&now.rec, &now.declared);
        let cpp = split_is_cpp(&self.folder);
        let mut files: HashMap<&str, String> = HashMap::new();
        let all: Vec<&Function> = rec.functions.iter().filter(|f| f.from == "c").collect();
        let ours: Vec<(&Function, Option<&str>)> = match tried {
            None => all.iter().map(|f| (*f, None)).collect(),
            Some(t) => t.iter().filter_map(|(e, d)| Some((*all.iter().find(|f| f.entry == *e)?, Some(d.as_str())))).collect(),
        };
        for (f, _) in &ours {
            files.entry(&f.source).or_insert_with(|| std::fs::read_to_string(tidy::source_of(&self.folder, f)).unwrap_or_default());
        }
        let statics: BTreeMap<u64, &str> = all
            .iter()
            .filter(|f| self.chosen.contains(&f.entry) && !first_pass::is_draft(&self.folder, Path::new(&f.source)))
            .map(|f| (f.entry, f.symbol.as_str()))
            .collect();
        ours.par_iter()
            .filter_map(|(f, instead)| {
                let text = &files[f.source.as_str()];
                let changed = instead.and_then(|d| {
                    // One that starts as a file does is a whole file.
                    if d.starts_with(tidy::INCLUDE_LINE) {
                        return Some(d.to_string());
                    }
                    let own = tidy::commented(text, &f.symbol)?;
                    Some(format!("{}{d}{}", &text[..own.start], &text[own.end..]))
                });
                if instead.is_some() && changed.is_none() {
                    return None;
                }
                let text = changed.as_ref().unwrap_or(text);
                let others: Vec<&str> = statics.iter().filter(|(e, _)| **e != f.entry).map(|(_, n)| *n).collect();
                let draft = first_pass::is_draft(&self.folder, Path::new(&f.source));
                let own = if draft { None } else { small_model::as_compiled(text, &[&f.symbol], f.alone, statics.contains_key(&f.entry), &others) };
                let text = own.as_deref().unwrap_or(text);
                let mut shares = false;
                let rest: String = text
                    .lines()
                    // An empty line in place of each, so what the compiler says of a line is of that one.
                    .map(|l| {
                        let is = l.contains("#include") && (l.contains("../include/matched.h\"") || l.contains("../include/context.h\""));
                        shares |= is;
                        // Nor is what's still the original's assembly any part of it.
                        if is || l.trim_start().starts_with(ASM_LINE) { "" } else { l }
                    })
                    .flat_map(|l| [l, "\n"])
                    .collect();
                let cpp = compiled_as_cpp(&f.source, cpp);
                let used = if shares { declared.print_of(&rest) } else { String::new() };
                let key = sha256_hex(format!("{cpp}{used}{rest}").as_bytes());
                let first = shares && cpp && now.header.is_some();
                let text = if shares && !first { format!("{}\n{}", declared.used_by(&rest), rest) } else { rest };
                Some((u32::try_from(f.entry).ok()?, key, first, Unit { text, cpp }))
            })
            .collect()
    }

    /// Every function's object as its source is now, or with what's tried in its place.
    fn objects(&self, now: &Now, tried: Option<&[(u64, String)]>) -> Result<Vec<(u32, String, Came)>, ToolError> {
        let keyed = self.units(now, tried);
        let new: Vec<&(u32, String, bool, Unit)> = {
            let kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
            let mut seen = BTreeSet::new();
            keyed.iter().filter(|(e, k, ..)| !kept.contains_key(&(u64::from(*e), k.clone())) && seen.insert((*e, k.clone()))).collect()
        };
        let (first, plain): (Vec<_>, Vec<_>) = new.into_iter().partition(|n| n.2);
        let read = |o: Result<Object, Failure>| match o {
            Ok(o) => {
                let bytes = whole::by_place(o.bytes(), &|n| now.places.find(n)).unwrap_or_else(|| o.bytes().to_vec());
                Object::read(bytes).map(Arc::new).ok_or_else(|| "its object can't be read".to_string())
            }
            Err(f) => Err(f.errors.iter().take(6).map(|(l, m)| format!("line {l}: {m}")).collect::<Vec<_>>().join("\n")),
        };
        let compiled = |all: &[&(u32, String, bool, Unit)], h: Option<&Header>| -> Vec<Came> {
            let units: Vec<Unit> = all.iter().map(|n| n.3.clone()).collect();
            if units.is_empty() { Vec::new() } else { self.split.compiler.compile_after(h, &units, &|_, o| read(o)) }
        };
        let made = [compiled(&first, now.header.as_ref()), compiled(&plain, None)].concat();
        let new = [first, plain].concat();
        let mut kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        for (n, m) in new.iter().zip(made) {
            kept.insert((u64::from(n.0), n.1.clone()), m);
        }
        Ok(keyed.into_iter().filter_map(|(e, k, ..)| Some((e, k.clone(), kept.get(&(u64::from(e), k))?.clone()))).collect())
    }

    /// Let go of what was compiled only to be tried: thousands of texts are, one by one.
    pub fn forget_tries(&self) {
        let mut kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        if kept.len() > MOST_KEPT {
            kept.clear();
        }
    }

    /// How each function built from source compares, or why it doesn't compile.
    pub fn grade(&self) -> Result<BTreeMap<u64, Result<Graded, String>>, ToolError> {
        deep(|| Ok(self.objects(&self.now()?, None)?.into_par_iter().map(|(e, _, o)| (u64::from(e), self.graded(e, o))).collect()))
    }

    fn graded(&self, e: u32, o: Came) -> Result<Graded, String> {
        let o = o?;
        let (Some(c), Some(s)) = (self.split.compiled(e, &o), self.split.score(e, &o)) else { return Err("its source doesn't define it".to_string()) };
        Ok(Graded { matched: u64::from(s.matched), out_of: u64::from(s.out_of), exact: s.exact, strict: u64::from(s.strict), print: print_of(&c) })
    }

    /// How each of `tried`, a function and another definition for it, compares: in the same order.
    /// Nothing is written.
    pub fn grade_these(&self, now: &Now, tried: &[(u64, String)]) -> Result<Vec<Result<Graded, String>>, ToolError> {
        deep(|| self.graded_these(now, tried))
    }

    fn graded_these(&self, now: &Now, tried: &[(u64, String)]) -> Result<Vec<Result<Graded, String>>, ToolError> {
        let mut made = self.objects(now, Some(tried))?.into_iter().peekable();
        let one = |(e, _): &(u64, String)| {
            // One whose file has no place for it isn't there.
            made.next_if(|m| u64::from(m.0) == *e).map_or_else(|| Err("its file doesn't have it".to_string()), |(e, _, o)| self.graded(e, o))
        };
        Ok(tried.iter().map(one).collect())
    }

    /// Whether each of `which` does what the original's does, run beside it on made-up inputs.
    pub fn behaves(&self, which: &BTreeSet<u64>) -> Result<BTreeMap<u64, (Verdict, String)>, ToolError> {
        deep(|| self.beside(self.objects(&self.now()?, None)?.into_iter().filter(|o| which.contains(&u64::from(o.0))).collect()))
    }

    /// The same for other definitions of them.
    pub fn these_behave(&self, now: &Now, tried: &[(u64, String)]) -> Result<BTreeMap<u64, (Verdict, String)>, ToolError> {
        deep(|| self.beside(self.objects(now, Some(tried))?))
    }

    /// How many sums each of these works out in another order than the original.
    pub fn sums_apart(&self, all: &[(u32, Object)]) -> BTreeMap<u32, usize> {
        let apart = |e: u32, o: &Object| {
            let (a, b) = fractions::both(&self.split, e, &self.split.compiled(e, o)?)?;
            let (a, b) = fractions::unlike(&a, &b);
            Some(a.len() + b.len())
        };
        deep(|| all.par_iter().map(|(e, o)| (*e, apart(*e, o).unwrap_or(0))).collect())
    }

    /// The same for the functions as they are now.
    pub fn sums_apart_now(&self, of: &BTreeSet<u64>) -> Result<BTreeMap<u32, usize>, ToolError> {
        let now = deep(|| self.objects(&self.now()?, None))?;
        let own: Vec<(u32, Object)> =
            now.into_iter().filter(|o| of.contains(&u64::from(o.0))).filter_map(|(e, _, o)| Object::read(o.ok()?.bytes().to_vec()).map(|o| (e, o))).collect();
        Ok(self.sums_apart(&own))
    }

    /// The same for objects from anywhere.
    pub fn objects_behave(&self, all: Vec<(u32, Object)>) -> Result<BTreeMap<u64, (Verdict, String)>, ToolError> {
        deep(|| self.beside(all.into_iter().map(|(e, o)| (e, String::new(), Ok(Arc::new(o)))).collect()))
    }

    fn beside(&self, all: Vec<(u32, String, Came)>) -> Result<BTreeMap<u64, (Verdict, String)>, ToolError> {
        let mut out = BTreeMap::new();
        let mut open: Vec<(u32, String, Vec<u8>)> = Vec::new();
        // The runs seldom reach a sum deep in a function, and what it rounds to may be a bit apart.
        let mut sums: BTreeMap<u32, String> = BTreeMap::new();
        {
            let known = self.behaved.lock().unwrap_or_else(PoisonError::into_inner);
            for (e, _, o) in all {
                let Some((o, c)) = o.ok().and_then(|o| self.split.compiled(e, &o).map(|c| (o, c))) else { continue };
                let print = print_of(&c);
                match known.get(&(u64::from(e), print.clone())) {
                    Some(v) => _ = out.insert(u64::from(e), v.clone()),
                    None => {
                        if let Some((a, b)) = fractions::both(&self.split, e, &c) {
                            let (a, b) = fractions::unlike(&a, &b);
                            if let Some(first) = a.first().or(b.first()) {
                                sums.insert(e, format!("a sum is worked out in another order: {first}"));
                            }
                        }
                        open.push((e, print, o.bytes().to_vec()));
                    }
                }
            }
        }
        let s = &self.split;
        let objects: Vec<(u32, Vec<u8>)> = open.iter().map(|o| (o.0, o.2.clone())).collect();
        if objects.is_empty() {
            return Ok(out);
        }
        let joined =
            join::join(s, &s.program.image.data, &objects).ok_or_else(|| ToolError::invalid("There's no room in the program for functions beside its own."))?;
        let read = Image::pe(joined.program).ok_or_else(|| ToolError::internal("the program with functions beside its own can't be read"))?;
        let Some(own) = read.sections.last() else { return Ok(out) };
        let bytes = read.data.get(own.offset as usize..(own.offset + own.raw) as usize).unwrap_or_default().to_vec();
        let known = Arc::new(beside::Known::new(s, (own.va, bytes), joined.doors));
        let found: BTreeMap<u32, (Verdict, String)> = joined
            .places
            .into_par_iter()
            .map(|(entry, (at, object))| {
                let (v, _, why) = beside::compare(s, &known, &beside::Made { entry, at, object });
                (entry, (v, why))
            })
            .collect();
        let mut kept = self.behaved.lock().unwrap_or_else(PoisonError::into_inner);
        for (e, print, _) in open {
            let v = found.get(&e).cloned().unwrap_or_else(|| (Verdict::Unknown, joined.left.get(&e).cloned().unwrap_or_default()));
            let v = match (v, sums.remove(&e)) {
                ((Verdict::Same, _), Some(why)) => (Verdict::Doubt, why),
                (v, _) => v,
            };
            kept.insert((u64::from(e), print), v.clone());
            out.insert(u64::from(e), v);
        }
        Ok(out)
    }

    /// What scores don't show: names that stand for more than one thing across the program, other
    /// things used by functions that aren't exact, and fractions worked out in another order.
    pub fn check(&self) -> Result<Checked, ToolError> {
        deep(|| self.checked())
    }

    fn checked(&self) -> Result<Checked, ToolError> {
        let s = &self.split;
        let (mut all, mut exact, mut made) = (BTreeMap::new(), BTreeSet::new(), BTreeMap::new());
        for (e, _, o) in self.objects(&self.now()?, None)? {
            let Some((o, c)) = o.ok().and_then(|o| s.compiled(e, &o).map(|c| (o, c))) else { continue };
            if s.score(e, &o).is_some_and(|n| n.exact) {
                exact.insert(e);
            }
            all.insert(e, things::uses(&s.target(e), &c));
            made.insert(e, c);
        }
        let (settled, clashes) = things::settle(&all, &exact);
        let mut out = Checked { names: settled.len(), clashes, ..Checked::default() };
        for (e, c) in made.iter().filter(|m| !exact.contains(m.0)) {
            let Some(f) = s.program.functions.get(e) else { continue };
            let o = things::other(&s.program, f, &s.target(*e), c, &settled);
            if !o.is_none() {
                out.other.insert(*e, o);
            }
            if let Some((a, b)) = fractions::both(s, *e, c) {
                let (mut a, mut b) = fractions::unlike(&a, &b);
                if a.is_empty() && b.is_empty() {
                    let known = |n: &str| settled.get(n).copied().or_else(|| craft_anything_decompile::score::address_in(n));
                    if let Some((x, y)) = fractions::both_from(s, *e, c, &known) {
                        (a, b) = fractions::unlike(&x, &y);
                    }
                }
                if !a.is_empty() || !b.is_empty() {
                    out.sums.insert(*e, (a, b));
                }
            }
        }
        Ok(out)
    }

    /// A program linked from the functions' objects alone, with none of the original's code.
    pub fn link(&self, out: &Path, watch: bool) -> Result<whole::Linked, ToolError> {
        let made = self.all_objects()?;
        let done = deep(|| whole::link(&self.split, &made, out, watch)).map_err(ToolError::invalid)?;
        let places = deep(|| whole::places(&self.split, &done, &made, out));
        let at = out.with_extension("places");
        craft_anything_platform::fs::write_atomic(&at, places.as_bytes())?;
        Ok(done)
    }

    /// The original with every function taken from the source, exact or not, written to `out`.
    /// Gives how many are in it, and why others aren't.
    pub fn joined(&self, out: &Path) -> Result<(usize, BTreeMap<u32, String>), ToolError> {
        let made = self.all_objects()?;
        let s = &self.split;
        let done = deep(|| join::join(s, &s.program.image.data, &made))
            .ok_or_else(|| ToolError::invalid("There's no room in the program for functions beside its own."))?;
        craft_anything_platform::fs::write_atomic(out, &done.program)?;
        Ok((done.places.len(), done.left))
    }

    /// The functions' objects, for a program linked from them alone.
    pub fn all_objects(&self) -> Result<Vec<(u32, Vec<u8>)>, ToolError> {
        Ok(deep(|| self.objects(&self.now()?, None))?.into_iter().filter_map(|(e, _, o)| Some((e, o.ok()?.bytes().to_vec()))).collect())
    }
}

/// The split at `folder` as it was last opened: opening one takes a while. None for one that has to
/// be built to be compared.
pub fn of(folder: &Path) -> Option<Arc<Light>> {
    static LAST: Mutex<Option<Arc<Light>>> = Mutex::new(None);
    let mut last = LAST.lock().unwrap_or_else(PoisonError::into_inner);
    if last.as_ref().is_none_or(|l| l.folder != folder) {
        *last = Light::open(folder).map(Arc::new);
    }
    last.clone()
}

/// What [`Light::check`] found.
#[derive(Debug, Default)]
pub struct Checked {
    pub names: usize,
    pub clashes: Vec<things::Clash>,
    pub other: BTreeMap<u32, things::Other>,
    pub sums: BTreeMap<u32, (Vec<fractions::Made>, Vec<fractions::Made>)>,
}

/// The same for the same instructions about the same things, whatever those are called.
fn print_of(c: &Compiled) -> String {
    let mut code = c.code.clone();
    let mut said = String::new();
    for (at, (r, relative)) in &c.refs {
        if let Some(b) = code.get_mut(*at as usize..*at as usize + 4) {
            b.fill(0);
        }
        said.push_str(&match r {
            Refers::Inside(k) => format!("{at} in {k} {relative}\n"),
            Refers::Symbol { content: Some(b), add, .. } => format!("{at} holds {b:x?}+{add}\n"),
            Refers::Symbol { name, add, .. } => {
                let to = score::address_in(name).map(u64::from).or_else(|| address_in_name(name));
                format!("{at} {}+{add}\n", to.map_or_else(|| "?".to_string(), |a| format!("{a:x}")))
            }
        });
    }
    sha256_hex([code, said.into_bytes()].concat().as_slice())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_with_other_types_is_the_one_place_its_called_that() {
        let rec: Record = serde_json::from_value(serde_json::json!({
            "version": 1, "compiler": {"family": "msvc", "program": "cl", "runs_in": "host"}, "flags": [], "flags_from": "", "functions": [],
            "symbols": {"?Make@@YAHH@Z": 4096, "Make": 4096, "?Draw@Fire@@QAEXXZ": 8192, "?Draw@Hose@@QAEXXZ": 12288}
        }))
        .unwrap();
        let places = Places::of(&rec);
        assert_eq!(places.find("?Make@@YAPAHH@Z"), Some(4096));
        assert_eq!(places.find("?Draw@Truck@@QAEXXZ"), None, "two are called that");
    }
}

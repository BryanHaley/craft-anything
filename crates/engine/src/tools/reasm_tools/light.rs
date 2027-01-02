//! A split's functions compiled by themselves and compared with the original's, without building the
//! program: thousands take minutes, and after a change only what it touches is compiled again. For
//! the programs the decompiler opens, each in its own way ([`super::sides`]); others go through
//! [`super::hybrid`].

pub use super::beside::Verdict;
use super::hybrid::{Declared, Function, Record, compiled_as_cpp, load_record, msvc_qualified, split_is_cpp, static_ones};
use super::sides::{Came, Described, Made, Side, Visual};
use super::{described, first_pass, small_model, tidy};
use craft_anything_decompile::compiler::{Header, Unit};
use craft_anything_decompile::object::Object;
use craft_anything_decompile::split::Split;
use craft_anything_decompile::{fractions, score, things, whole};
use craft_anything_evidence::{ToolError, sha256_hex};
use craft_anything_platform::sync::Mutex;
use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, PoisonError};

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
    side: Box<dyn Side>,
    /// Functions whose compiler passed them arguments in registers it chose.
    chosen: BTreeSet<u64>,
    /// By a function and everything it's compiled from.
    kept: Mutex<HashMap<(u64, String), Came>>,
    /// How each of those compares.
    scored: Mutex<HashMap<(u64, String), Result<Graded, String>>>,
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
pub(super) fn deep<R: Send>(f: impl FnOnce() -> R + Send) -> R {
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
        if described::is(folder) {
            let side = Box::new(Described(deep(|| described::open(folder)).map_err(|e| log::warn!("{}: {e}", folder.display())).ok()?));
            return Some(Self {
                folder: folder.to_path_buf(),
                side,
                chosen: BTreeSet::new(),
                kept: Mutex::default(),
                scored: Mutex::default(),
                behaved: Mutex::default(),
            });
        }
        if rec.compiler.family != "msvc" || rec.compiler.runs_in != "host" {
            return None;
        }
        let split = deep(|| Split::open(folder)).ok()?;
        let whole = Record { functions: rec.functions.iter().map(|f| Function { source: String::new(), ..f.clone() }).collect(), ..rec };
        let chosen = static_ones(folder, &whole).into_keys().collect();
        Some(Self {
            folder: folder.to_path_buf(),
            side: Box::new(Visual(split)),
            chosen,
            kept: Mutex::default(),
            scored: Mutex::default(),
            behaved: Mutex::default(),
        })
    }

    pub fn folder(&self) -> &Path {
        &self.folder
    }

    pub fn now(&self) -> Result<Now, ToolError> {
        let rec = load_record(&self.folder)?.ok_or_else(|| ToolError::invalid("There's no hybrid build yet (native_reasm_hybrid)."))?;
        let declared = Declared::open(&self.folder);
        let first = std::path::absolute(self.folder.join(small_model::HEADER)).unwrap_or_default();
        let (header, mistakes) = if !first.is_file() {
            (None, Vec::new())
        } else {
            let text = format!("#include \"{}\"\n", first.display());
            match self.side.header(&text) {
                None => (None, self.side.mistakes(&text)),
                Some(Ok(h)) => (Some(h), Vec::new()),
                Some(Err(f)) => {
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
                let text = if shares && !first { format!("{}\n{}{rest}", declared.used_by(&rest), self.side.own_starts()) } else { rest };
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
        let compiled = |all: &[&(u32, String, bool, Unit)], h: Option<&Header>| -> Vec<Came> {
            let units: Vec<(u32, Unit)> = all.iter().map(|n| (n.0, n.3.clone())).collect();
            if units.is_empty() { Vec::new() } else { self.side.compile(h, &units, &|n| now.places.find(n)) }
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
            self.scored.lock().unwrap_or_else(PoisonError::into_inner).clear();
        }
    }

    /// How each function built from source compares, or why it doesn't compile.
    pub fn grade(&self) -> Result<BTreeMap<u64, Result<Graded, String>>, ToolError> {
        deep(|| Ok(self.objects(&self.now()?, None)?.into_par_iter().map(|(e, k, o)| (u64::from(e), self.graded(e, k, o))).collect()))
    }

    fn graded(&self, e: u32, key: String, o: Came) -> Result<Graded, String> {
        let key = (u64::from(e), key);
        if let Some(g) = self.scored.lock().unwrap_or_else(PoisonError::into_inner).get(&key) {
            return g.clone();
        }
        let g = o.and_then(|o| self.side.graded(e, &o).ok_or_else(|| "its source doesn't define it".to_string()));
        self.scored.lock().unwrap_or_else(PoisonError::into_inner).insert(key, g.clone());
        g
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
            made.next_if(|m| u64::from(m.0) == *e).map_or_else(|| Err("its file doesn't have it".to_string()), |(e, k, o)| self.graded(e, k, o))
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
        let own: Vec<(u32, Arc<Made>)> = all.iter().filter_map(|(e, o)| Some((*e, Arc::new(Made::Visual(Object::read(o.bytes().to_vec())?))))).collect();
        self.apart(&own)
    }

    fn apart(&self, all: &[(u32, Arc<Made>)]) -> BTreeMap<u32, usize> {
        deep(|| all.par_iter().map(|(e, o)| (*e, self.side.sums(*e, o).map_or(0, |(a, b)| a.len() + b.len()))).collect())
    }

    /// The same for the functions as they are now.
    pub fn sums_apart_now(&self, of: &BTreeSet<u64>) -> Result<BTreeMap<u32, usize>, ToolError> {
        let now = deep(|| self.objects(&self.now()?, None))?;
        let own: Vec<(u32, Arc<Made>)> = now.into_iter().filter(|o| of.contains(&u64::from(o.0))).filter_map(|(e, _, o)| Some((e, o.ok()?))).collect();
        Ok(self.apart(&own))
    }

    /// The same for objects from anywhere.
    pub fn objects_behave(&self, all: Vec<(u32, Object)>) -> Result<BTreeMap<u64, (Verdict, String)>, ToolError> {
        deep(|| self.beside(all.into_iter().map(|(e, o)| (e, String::new(), Ok(Arc::new(Made::Visual(o))))).collect()))
    }

    fn beside(&self, all: Vec<(u32, String, Came)>) -> Result<BTreeMap<u64, (Verdict, String)>, ToolError> {
        let mut out = BTreeMap::new();
        let mut open: Vec<(u32, String, Arc<Made>)> = Vec::new();
        // The runs seldom reach a sum deep in a function, and what it rounds to may be a bit apart.
        let mut sums: BTreeMap<u32, String> = BTreeMap::new();
        {
            let known = self.behaved.lock().unwrap_or_else(PoisonError::into_inner);
            for (e, _, o) in all {
                let Some((o, print)) = o.ok().and_then(|o| self.side.print(e, &o).map(|p| (o, p))) else { continue };
                match known.get(&(u64::from(e), print.clone())) {
                    Some(v) => _ = out.insert(u64::from(e), v.clone()),
                    None => {
                        if let Some((a, b)) = self.side.sums(e, &o)
                            && let Some(first) = a.first().or(b.first())
                        {
                            sums.insert(e, format!("a sum is worked out in another order: {first}"));
                        }
                        open.push((e, print, o));
                    }
                }
            }
        }
        if open.is_empty() {
            return Ok(out);
        }
        let objects: Vec<(u32, Arc<Made>)> = open.iter().map(|o| (o.0, o.2.clone())).collect();
        let found = self.side.beside(&objects)?;
        let mut kept = self.behaved.lock().unwrap_or_else(PoisonError::into_inner);
        for (e, print, _) in open {
            let v = found.get(&e).cloned().unwrap_or((Verdict::Unknown, String::new()));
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
        let all = self.all()?;
        Ok(deep(|| self.side.check(all)))
    }

    /// A program linked from the functions' objects alone, with none of the original's code.
    pub fn link(&self, out: &Path, watch: bool) -> Result<whole::Linked, ToolError> {
        let made = self.all()?;
        deep(|| self.side.link(&made, out, watch))
    }

    /// The original with every function taken from the source, exact or not, written to `out`.
    /// Gives how many are in it, and why others aren't.
    pub fn joined(&self, out: &Path) -> Result<(usize, BTreeMap<u32, String>), ToolError> {
        let made = self.all()?;
        deep(|| self.side.joined(&made, out))
    }

    fn all(&self) -> Result<Vec<(u32, Arc<Made>)>, ToolError> {
        Ok(deep(|| self.objects(&self.now()?, None))?.into_iter().filter_map(|(e, _, o)| Some((e, o.ok()?))).collect())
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

//! The Deep-mode hook the native tools consult.
//!
//! When the session is **not** clean-room (Deep mode is on) and Ghidra is installed, the native
//! decompile path prefers Ghidra's result through the *same* tool id (`native_function_pseudocode`),
//! recording `environment.engine = "ghidra"` and a higher confidence. When Deep mode is off, or
//! Ghidra is absent, or anything about the bridge fails, this returns `None` and the caller falls
//! back to the built-in clean-room lifter — the clean-room path is never changed.
//!
//! The Ghidra session is launched lazily on first use and cached on the target, keyed by the
//! target's content and an analysis settings hash. A launch that fails is remembered so we don't
//! retry it on every call.

use crate::settings::Settings;
use crate::tool::{Ctx, ToolOutput};
use craft_anything_engines::ghidra::{self, DeepDecompiler, DeepFunction};
use craft_anything_evidence::{Confidence, Environment, EvidenceBuilder, Limitation, Location, ToolError, host_triple};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

/// The analysis settings hash for the default Deep profile. Part of the project cache key, so a
/// different pinned language re-analyses rather than reusing the auto-detected project.
fn settings_hash(language_id: Option<&str>, input: Option<&str>) -> String {
    let mut seed = format!("craft-anything-ghidra-fast-profile-v2|lang={}", language_id.unwrap_or(""));
    if let Some(v) = input {
        seed.push_str(&format!("|input={v}"));
    }
    craft_anything_evidence::sha256_hex(seed.as_bytes())
}

/// A per-target Ghidra language override set by `core_target_open` (wins over the global setting).
pub struct LanguageOverride(pub String);

/// Cached decision for one target: a live provider, or why there isn't one.
struct DeepSlot {
    provider: Result<Arc<dyn DeepDecompiler>, String>,
}

/// How long Ghidra's one-time analysis of a target may take by default: a big game can take hours,
/// and it's saved, so later sessions open it in moments.
const ANALYSIS_LIMIT_SECS: u64 = 8 * 3600;

/// Why Ghidra wasn't used, as said to the builder. These say only that; the caller adds what it did
/// instead (the built-in decompiler's answer, or that no function was found).
/// Deep mode is on but Ghidra isn't installed.
pub const NOT_INSTALLED: &str = "Deep mode is on, but Ghidra isn't installed. The person can get Ghidra from Settings → Engines.";

/// Get (or lazily create) the deep provider for the active target. `Err(Some(why))`: Deep mode is
/// on but Ghidra can't be used; `Err(None)`: Clean room (never launches). Either way the caller
/// uses the built-in engine.
fn provider_for_active(ctx: &mut Ctx<'_>) -> Result<Arc<dyn DeepDecompiler>, Option<String>> {
    if ctx.session.clean_room() {
        return Err(None);
    }
    // Already decided for this target?
    if let Ok(t) = ctx.session.active()
        && let Some(slot) = t.ext.get::<DeepSlot>()
    {
        return slot.provider.clone().map_err(Some);
    }

    // The target's bytes and identity.
    let (bytes, sha256) = match ctx.session.active() {
        Ok(t) => (t.target.bytes.clone(), t.target.sha256.clone()),
        Err(_) => return Err(None),
    };
    if bytes.is_empty() {
        return remember(ctx, Err("Ghidra needs the program's bytes, which aren't loaded, so the built-in decompiler was used.".into()));
    }

    // A per-target language override (from core_target_open) wins over the global setting.
    let language = ctx.session.active().ok().and_then(|t| t.ext.get::<LanguageOverride>().map(|o| o.0.clone()));
    // A file Ghidra has no loader for (a classic Mac application) is laid out by us first; raw 68k
    // code (a ROM) goes in at its address with our functions.
    let raw = ctx.session.active().ok().and_then(|t| t.target.raw.clone());
    let input = match raw {
        Some(raw) => super::native_common::native(ctx).ok().and_then(|n| super::deep_input::raw_input(&bytes, &raw, &n.img, &n.prog)),
        None => super::deep_input::deep_input(&bytes),
    };
    let (bytes, sha256): (Arc<[u8]>, String) = match &input {
        Some(i) => (Arc::from(i.bytes.as_slice()), craft_anything_evidence::sha256_hex(&i.bytes)),
        None => (bytes, sha256),
    };
    // Not remembered: once the person installs Ghidra, the next call uses it.
    let Some((cfg, digest)) = config(&ctx.session.settings, language, input.as_ref()) else {
        return Err(Some(NOT_INSTALLED.into()));
    };
    let cancel = ctx.cancel.clone();
    let cancel_fn = move || cancel.is_cancelled();
    let progress = ctx.progress;
    let report = |f: f32, m: &str| (progress)(crate::tool::Progress { fraction: Some(f), message: m.to_string() });

    match ghidra::Session::start(&cfg, bytes.as_ref(), &sha256, &digest, &cancel_fn, &report) {
        Ok(session) => {
            // What was worked out before goes into this run's analysis first: the saved analysis
            // is read-only, so it's sent on every start.
            if let Some(r) = send_symbols(ctx, &session, false)
                && let Some(e) = r.get("error")
            {
                log::warn!("Ghidra didn't take the names and types: {e}");
            }
            remember(ctx, Ok(Arc::new(session)))
        }
        // Stopped by the caller: try again next time rather than remembering a failure.
        Err(ghidra::GhidraError::Cancelled) => Err(Some("Ghidra was stopped before it was ready.".into())),
        Err(e) => {
            log::warn!("Deep mode (Ghidra) unavailable; using the built-in engine: {e}");
            remember(ctx, Err(format!("Ghidra couldn't open this program ({e}).")))
        }
    }
}

/// Ghidra's settings for a target (and its analysis settings hash), the same for the app and the
/// builder's tool server so both find one shared analysis. `None`: Ghidra isn't installed.
fn config(settings: &Settings, language_override: Option<String>, input: Option<&super::deep_input::DeepInput>) -> Option<(ghidra::Config, String)> {
    let g = &settings.engines.ghidra;
    // Our layout of a Mac application only reads right in our language, unless the person pinned
    // another for this target.
    let language_id = language_override.or_else(|| input.map(|i| i.language.clone())).or_else(|| g.language_id.clone());
    let digest = settings_hash(language_id.as_deref(), input.map(|i| i.version.as_str()));
    let cfg = ghidra::Config {
        analyze_headless: settings.ghidra_launcher()?,
        java_home: settings.ghidra_java(),
        startup_timeout: Duration::from_secs(g.startup_timeout_secs.unwrap_or(ANALYSIS_LIMIT_SECS)),
        store_dir: settings.engine_store_dir(),
        language_id,
        compiler_spec: g.compiler_spec.clone(),
        memory_gb: g.memory_gb,
        addons: input.map(|i| i.addons.clone()).unwrap_or_default(),
        raw_import: input.map(|i| i.raw.clone()),
    };
    Some((cfg, digest))
}

/// Analyse a program with Ghidra ahead of time (Deep mode), so the builder's first decompile opens
/// a saved analysis instead of waiting hours for one. Shares the analysis with any other process
/// doing the same. `progress` gets a line now and then.
pub fn prepare(settings: &Settings, bytes: &[u8], sha256: &str, progress: &(dyn Fn(&str) + Send + Sync)) -> Result<(), String> {
    // The same input the session will open, or the two would make different analyses.
    let input = super::deep_input::deep_input(bytes);
    let laid_out = input.as_ref().map(|i| craft_anything_evidence::sha256_hex(&i.bytes));
    let (bytes, sha256) = match (&input, &laid_out) {
        (Some(i), Some(s)) => (i.bytes.as_slice(), s.as_str()),
        _ => (bytes, sha256),
    };
    let (cfg, digest) = config(settings, None, input.as_ref()).ok_or_else(|| NOT_INSTALLED.to_string())?;
    ANALYSING.fetch_add(1, Ordering::SeqCst);
    let closing = || CLOSING.load(Ordering::SeqCst);
    let result = ghidra::analyse(&cfg, bytes, sha256, &digest, &closing, &|_, m: &str| progress(m)).map(|_| ()).map_err(|e| e.to_string());
    ANALYSING.fetch_sub(1, Ordering::SeqCst);
    result
}

/// Analyses [`prepare`] has under way, and whether they are being stopped.
static ANALYSING: AtomicUsize = AtomicUsize::new(0);
static CLOSING: AtomicBool = AtomicBool::new(false);

/// The app is closing: stop every analysis [`prepare`] started and wait up to `within` for them to
/// end, as nothing acts on a process's drop once the app has gone (#946).
pub fn stop_analyses(within: Duration) {
    if ANALYSING.load(Ordering::SeqCst) == 0 {
        return;
    }
    CLOSING.store(true, Ordering::SeqCst);
    let until = std::time::Instant::now() + within;
    while ANALYSING.load(Ordering::SeqCst) > 0 && std::time::Instant::now() < until {
        std::thread::sleep(Duration::from_millis(50));
    }
    CLOSING.store(false, Ordering::SeqCst);
}

/// What the person and the builder worked out about the active target, as the deep engine takes
/// it ([`DeepDecompiler::apply_symbols`]), with our addresses moved into its space.
/// Everything worked out, for the deep engine. With `even_empty` false (Ghidra starting), `None`
/// when there's nothing; after a change it's sent even empty, so a cleared last name is cleared there.
fn symbols_for(ctx: &mut Ctx<'_>, rebase: ghidra::Rebase, even_empty: bool) -> Option<serde_json::Value> {
    let t = ctx.session.active().ok()?;
    let a = &t.annotations;
    if !even_empty && a.names.is_empty() && a.structs.is_empty() && a.types.is_empty() && a.locals.is_empty() {
        return None;
    }
    let at = |addr: u64| format!("{:#x}", rebase.to_engine(addr));
    let names: Vec<_> = a.names.iter().map(|(&addr, name)| serde_json::json!({"address": at(addr), "name": name})).collect();
    let structs: Vec<_> = a.structs.iter().map(|(name, s)| serde_json::json!({"name": name, "size": s.size, "fields": s.fields})).collect();
    let types: Vec<_> = a.types.iter().map(|(&addr, ty)| serde_json::json!({"address": at(addr), "type": ty})).collect();
    let locals: Vec<_> =
        a.locals.iter().flat_map(|(&f, m)| m.iter().map(move |(from, to)| serde_json::json!({"function": at(f), "from": from, "to": to}))).collect();
    Some(serde_json::json!({"names": names, "structs": structs, "types": types, "locals": locals}))
}

/// Push the active target's names, structs, types and locals into a deep engine that is already
/// running for it (never starts one). `None` when there's no running engine or nothing to send;
/// otherwise what it took, or why it couldn't.
pub fn push_symbols(ctx: &mut Ctx<'_>) -> Option<serde_json::Value> {
    if ctx.session.clean_room() {
        return None;
    }
    let provider = ctx.session.active().ok()?.ext.get::<DeepSlot>()?.provider.clone().ok()?;
    send_symbols(ctx, provider.as_ref(), true)
}

fn send_symbols(ctx: &mut Ctx<'_>, provider: &dyn DeepDecompiler, even_empty: bool) -> Option<serde_json::Value> {
    let our_base = super::native_common::native(ctx).ok()?.img.bin.image_base;
    let symbols = symbols_for(ctx, ghidra::Rebase::for_engine(our_base, provider), even_empty)?;
    Some(match provider.apply_symbols(&symbols) {
        Ok(v) => v,
        Err(e) => serde_json::json!({"error": e.to_string()}),
    })
}

fn remember(ctx: &mut Ctx<'_>, provider: Result<Arc<dyn DeepDecompiler>, String>) -> Result<Arc<dyn DeepDecompiler>, Option<String>> {
    if let Ok(t) = ctx.session.active_mut() {
        t.ext.insert(Arc::new(DeepSlot { provider: provider.clone() }));
    }
    provider.map_err(Some)
}

/// An address for the deep engine, and whose address space it is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum At {
    /// The built-in engine's, as every other tool reports it.
    Ours(u64),
    /// Already Ghidra's: the address in a name Ghidra made (`FUN_00101160`).
    Engine(u64),
}

/// Decompile the function at `at` with the deep engine if available. `our_base` is the image
/// base the built-in engine reads the program at; Ghidra may have loaded it elsewhere (a
/// position-independent ELF goes to 0x100000), so addresses are moved between the two.
/// `Err(why)` → the caller uses the built-in lifter and passes on why Ghidra wasn't used (`None`
/// in Clean room). `Ok(Err(..))` only for a cancellation the caller should surface.
/// `extra` is added to the result as it is (what the built-in analysis knows about the function
/// that Ghidra's text leaves out, such as the strings each switch case loads).
pub fn pseudo_code(
    ctx: &mut Ctx<'_>,
    at: At,
    our_base: u64,
    params: serde_json::Value,
    extra: serde_json::Map<String, serde_json::Value>,
) -> Result<Result<ToolOutput, ToolError>, Option<String>> {
    let provider = provider_for_active(ctx)?;
    let rebase = ghidra::Rebase::for_engine(our_base, &*provider);
    let entry = match at {
        At::Ours(a) => rebase.to_engine(a),
        At::Engine(a) => a,
    };
    match provider.decompile(entry) {
        Ok(Some(df)) => {
            let renames = user_renames(ctx, rebase);
            Ok(build_evidence(ctx, provider.as_ref(), df, rebase, &renames, params, extra))
        }
        Ok(None) => Err(Some("Ghidra had no answer for this function.".into())),
        Err(ghidra::GhidraError::Cancelled) => Ok(Err(ToolError::cancelled())),
        Err(e) => {
            log::warn!("Ghidra decompile failed; falling back to the built-in engine: {e}");
            // A dead bridge (Ghidra crashed or was killed) is started again on the next call; the
            // saved analysis makes that quick.
            if matches!(e, ghidra::GhidraError::Connection(_) | ghidra::GhidraError::Protocol(_))
                && let Ok(t) = ctx.session.active_mut()
            {
                t.ext.remove::<DeepSlot>();
            }
            Err(Some(match e {
                // The bridge looks up the function containing the address and, when its analysis
                // has none, tries to make one there; the message says why it couldn't.
                ghidra::GhidraError::Bridge { ref code, ref message } if code == "not_found" => {
                    format!("Ghidra's analysis has no function at this address and it couldn't make one: {message}.")
                }
                e => format!("Ghidra couldn't decompile this function ({e})."),
            }))
        }
    }
}

/// One instruction as the deep engine decodes it, at our address.
pub struct DeepInsn {
    pub addr: u64,
    pub bytes: String,
    pub text: String,
    pub label: Option<String>,
}

/// A function's name, its instructions, and whether the list was cut short.
pub type DeepListing = (String, Vec<DeepInsn>, bool);

/// The instructions of the function at `at`, decoded by the deep engine (Ghidra), at our
/// addresses: for code the built-in decoder doesn't read (the xv6 builder wrote RISC-V entry and
/// trap code from memory because nothing would show it the instructions). `Err(why)` when there's
/// no deep engine or it couldn't; `Ok(Err(e))` for a stop.
pub fn disassembly(ctx: &mut Ctx<'_>, at: At, our_base: u64) -> Result<Result<DeepListing, ToolError>, String> {
    let provider = provider_for_active(ctx).map_err(|why| why.unwrap_or_else(|| "Deep mode is off".into()))?;
    let rebase = ghidra::Rebase::for_engine(our_base, &*provider);
    let entry = match at {
        At::Ours(a) => rebase.to_engine(a),
        At::Engine(a) => a,
    };
    match provider.disassemble(entry) {
        Ok(Some(v)) => {
            let name = v.get("name").and_then(serde_json::Value::as_str).unwrap_or_default().to_string();
            let insns: Vec<DeepInsn> = v["instructions"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|i| {
                    let a = i.get("address").and_then(serde_json::Value::as_str).and_then(|s| {
                        // An address Ghidra writes with its space (`ram:0000020a`) is read too.
                        let s = s.trim_start_matches("0x");
                        u64::from_str_radix(s.rsplit(':').next().unwrap_or(s), 16).ok()
                    })?;
                    Some(DeepInsn {
                        addr: rebase.from_engine(a),
                        bytes: i.get("bytes").and_then(serde_json::Value::as_str).unwrap_or_default().to_string(),
                        text: i.get("text").and_then(serde_json::Value::as_str).unwrap_or_default().to_string(),
                        label: i.get("label").and_then(serde_json::Value::as_str).map(str::to_string),
                    })
                })
                .collect();
            // Never an empty listing passed off as the function's: say what came back.
            let listed = v["instructions"].as_array().map_or(0, Vec::len);
            if insns.is_empty() {
                let first = v["instructions"].get(0).map(|i| i.to_string()).unwrap_or_default();
                return Err(if listed == 0 {
                    format!("Ghidra listed no instructions for {name} at {entry:#x}.")
                } else {
                    format!("Ghidra listed {listed} instructions, but their addresses couldn't be read (the first: {first}).")
                });
            }
            Ok(Ok((name, insns, v.get("truncated").and_then(serde_json::Value::as_bool).unwrap_or(false))))
        }
        Ok(None) => Err("Ghidra had no function there.".into()),
        Err(ghidra::GhidraError::Cancelled) => Ok(Err(ToolError::cancelled())),
        Err(e) => {
            if matches!(e, ghidra::GhidraError::Connection(_) | ghidra::GhidraError::Protocol(_))
                && let Ok(t) = ctx.session.active_mut()
            {
                t.ext.remove::<DeepSlot>();
            }
            Err(format!("Ghidra couldn't list its instructions ({e})."))
        }
    }
}

/// One reference the deep engine knows, at our addresses.
pub struct DeepRef {
    pub from: u64,
    /// The engine's own kind (`UNCONDITIONAL_CALL`, `DATA`, `READ`, `PARAM`…).
    pub kind: String,
    pub call: bool,
    pub data: bool,
    pub function: Option<(String, u64)>,
}

/// What the deep engine said about the references to an address: each one, and what it searched
/// (its instruction and function counts, whether its analysis was cut short, whether the list was).
pub struct DeepRefs {
    pub refs: Vec<DeepRef>,
    pub instructions: u64,
    pub functions: u64,
    pub cut_short: bool,
    pub truncated: bool,
    /// The address the engine looked at, in its own words (with its space: `mem:0649`).
    pub engine_address: Option<String>,
    /// The engine's instructions' operands were read too (no references, or an address outside
    /// its code space), and how many of these came only from them.
    pub operand_scan: bool,
    pub from_operands: u64,
    /// The engine that answered, for the evidence.
    pub environment: Environment,
}

fn engine_hex(v: &serde_json::Value) -> Option<u64> {
    let s = v.as_str()?.trim_start_matches("0x");
    u64::from_str_radix(s.rsplit(':').next().unwrap_or(s), 16).ok()
}

/// The most function entries sent with a references request.
const MAX_ENTRIES_SENT: usize = 50_000;

/// Who refers to `at` (ours), from the deep engine's references, moved into our addresses: for
/// code the built-in decoder doesn't read. `Err(why)` when there's no deep engine or it couldn't;
/// `Ok(Err(e))` for a stop.
pub fn references(ctx: &mut Ctx<'_>, at: u64, name: Option<&str>, our_base: u64) -> Result<Result<DeepRefs, ToolError>, String> {
    let provider = provider_for_active(ctx).map_err(|why| why.unwrap_or_else(|| "Deep mode is off".into()))?;
    let rebase = ghidra::Rebase::for_engine(our_base, &*provider);
    // Our functions, from the symbols: Ghidra makes none where nothing it follows calls (an
    // interrupt handler), and its references from there were missing.
    let entries: Vec<(u64, u64)> = super::native_common::native(ctx)
        .map(|st| st.prog.functions.values().take(MAX_ENTRIES_SENT).map(|f| (rebase.to_engine(f.entry), rebase.to_engine(f.end))).collect())
        .unwrap_or_default();
    match provider.references(rebase.to_engine(at), name, &entries) {
        Ok(Some(v)) => {
            let listed = v["references"].as_array().map_or(0, Vec::len);
            let refs: Vec<DeepRef> = v["references"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|r| {
                    let function = r.get("function").and_then(serde_json::Value::as_str).zip(r.get("function_address").and_then(engine_hex));
                    Some(DeepRef {
                        from: rebase.from_engine(engine_hex(r.get("from")?)?),
                        kind: r.get("type").and_then(serde_json::Value::as_str).unwrap_or_default().to_string(),
                        call: r.get("call").and_then(serde_json::Value::as_bool).unwrap_or(false),
                        data: r.get("data").and_then(serde_json::Value::as_bool).unwrap_or(false),
                        function: function.map(|(n, a)| (n.to_string(), rebase.from_engine(a))),
                    })
                })
                .collect();
            if refs.len() < listed {
                let first = v["references"].get(0).map(|r| r.to_string()).unwrap_or_default();
                return Err(format!(
                    "Ghidra listed {listed} references, but {} of their addresses couldn't be read (the first: {first}).",
                    listed - refs.len()
                ));
            }
            let n = |k: &str| v.get(k).and_then(serde_json::Value::as_u64).unwrap_or(0);
            let b = |k: &str| v.get(k).and_then(serde_json::Value::as_bool).unwrap_or(false);
            let environment = Environment {
                clean_room: false,
                engine: provider.engine().to_string(),
                engine_version: provider.engine_version(),
                host: host_triple(),
                language_id: provider.language_id(),
            };
            Ok(Ok(DeepRefs {
                refs,
                instructions: n("instructions"),
                functions: n("functions"),
                cut_short: b("analysis_cut_short"),
                truncated: b("truncated"),
                engine_address: v.get("engine_address").and_then(serde_json::Value::as_str).map(str::to_string),
                operand_scan: b("operand_scan"),
                from_operands: n("from_operands"),
                environment,
            }))
        }
        Ok(None) => Err("Ghidra had nothing at that address.".into()),
        Err(ghidra::GhidraError::Cancelled) => Ok(Err(ToolError::cancelled())),
        Err(e) => {
            if matches!(e, ghidra::GhidraError::Connection(_) | ghidra::GhidraError::Protocol(_))
                && let Ok(t) = ctx.session.active_mut()
            {
                t.ext.remove::<DeepSlot>();
            }
            Err(format!("Ghidra couldn't list its references ({e})."))
        }
    }
}

/// A name Ghidra may use → the person's name for it, and the address (ours) they named.
type Renames = HashMap<String, (String, u64)>;

/// For each address the person named, the names Ghidra may give it, each with the person's name:
/// the ones Ghidra makes from its own address (`FUN_00101160`, `DAT_…`, `LAB_…`) and the program's
/// own symbol, which Ghidra uses too. Our made-up `sub_…` names are left out; Ghidra never uses them.
fn user_renames(ctx: &mut Ctx<'_>, rebase: ghidra::Rebase) -> Renames {
    let mut out = Renames::new();
    let Ok(st) = super::native_common::native(ctx) else { return out };
    let Ok(t) = ctx.session.active() else { return out };
    for (&a, name) in &t.annotations.names {
        let theirs = rebase.to_engine(a);
        for prefix in ["FUN", "DAT", "LAB"] {
            out.entry(format!("{prefix}_{theirs:08x}")).or_insert_with(|| (name.clone(), a));
        }
        if let Some(symbol) = st.prog.name_at(a).filter(|n| n != name && !n.starts_with("sub_")) {
            out.entry(symbol).or_insert_with(|| (name.clone(), a));
        }
    }
    out
}

/// A piece of C text: an identifier, or anything else kept as it is (spaces, punctuation, numbers,
/// a whole comment, a whole string or character literal).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Piece<'a> {
    Word(&'a str),
    Text(&'a str),
}

/// Split C text into [`Piece`]s. A comment (`//…`, `/*…*/`) or a literal is one piece of text, so
/// nothing inside it is renamed and a quote inside a comment doesn't start a literal.
fn c_pieces(code: &str) -> Vec<Piece<'_>> {
    let b = code.as_bytes();
    let len = b.len();
    let at = |i: usize| b.get(i).copied();
    let ident = |c: Option<u8>| c.is_some_and(|c| c.is_ascii_alphanumeric() || c == b'_');
    let mut out = Vec::new();
    // Pieces end only at ASCII bytes, so every slice below is on a character boundary.
    fn push<'a>(out: &mut Vec<Piece<'a>>, code: &'a str, from: usize, to: usize, word: bool) {
        if let Some(s) = code.get(from..to).filter(|s| !s.is_empty()) {
            out.push(if word { Piece::Word(s) } else { Piece::Text(s) });
        }
    }
    let (mut i, mut text_from) = (0usize, 0usize);
    while i < len {
        let c = at(i);
        let next = at(i + 1);
        i = if c == Some(b'/') && next == Some(b'/') {
            (i + 2..len).find(|&j| at(j) == Some(b'\n')).unwrap_or(len)
        } else if c == Some(b'/') && next == Some(b'*') {
            (i + 2..len).find(|&j| at(j) == Some(b'*') && at(j + 1) == Some(b'/')).map_or(len, |j| j + 2)
        } else if c == Some(b'"') || c == Some(b'\'') {
            let mut j = i + 1;
            while j < len && at(j) != c {
                j += if at(j) == Some(b'\\') { 2 } else { 1 };
            }
            (j + 1).min(len)
        } else if c.is_some_and(|c| c.is_ascii_alphabetic() || c == b'_') {
            let end = (i..len).find(|&j| !ident(at(j))).unwrap_or(len);
            push(&mut out, code, text_from, i, false);
            push(&mut out, code, i, end, true);
            text_from = end;
            end
        } else if ident(c) {
            // A number: its digits and suffix (0x401140, 10UL) are text, not a name.
            (i..len).find(|&j| !ident(at(j))).unwrap_or(len)
        } else {
            i + 1
        };
    }
    push(&mut out, code, text_from, len, false);
    out
}

/// `code` with every whole identifier that is a key of `renames` replaced by its value
/// (`check_key` is replaced; `check_key_v2`, `my_check_key`, a struct field `obj->check_key` or
/// `s.check_key`, a qualified `A::check_key`, comments and the text of a string or character literal aren't).
/// Pseudo-C as the reader should see it: the person's names for this function's locals, and a
/// first line naming any guessed names it uses (a wrong name makes the rest harder to read, so a
/// guess is said to be one). Returns the code and the guesses it uses.
pub(crate) fn with_names(code: &str, entry: u64, a: &crate::session::Annotations) -> (String, Vec<String>) {
    let locals: HashMap<String, String> = a.locals.get(&entry).map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect()).unwrap_or_default();
    let code = rename_identifiers(code, &locals);
    let guesses: Vec<String> = a
        .name_notes
        .iter()
        .filter(|(_, n)| n.confidence == crate::session::NameConfidence::Guess)
        .filter_map(|(addr, _)| a.names.get(addr))
        .filter(|name| code.contains(name.as_str()))
        .cloned()
        .collect();
    if guesses.is_empty() {
        return (code, guesses);
    }
    (format!("// Guessed names, not confirmed: {}\n{code}", guesses.join(", ")), guesses)
}

pub(crate) fn rename_identifiers(code: &str, renames: &HashMap<String, String>) -> String {
    if renames.is_empty() {
        return code.to_string();
    }
    let mut out = String::with_capacity(code.len());
    // Whether the last text before a name ends in `.`, `->` or `::`: the name is then a field or
    // a member of a namespace or class, not the program-wide name being renamed.
    let mut field = false;
    for p in c_pieces(code) {
        match p {
            Piece::Word(w) => {
                out.push_str(if field { w } else { renames.get(w).map_or(w, String::as_str) });
                field = false;
            }
            Piece::Text(t) => {
                let end = t.trim_end();
                field = if end.is_empty() { field } else { end.ends_with('.') || end.ends_with("->") || end.ends_with("::") };
                out.push_str(t);
            }
        }
    }
    out
}

/// Whether `s` can stand in C code as a name: letters, digits and `_`, not starting with a digit,
/// and not a C keyword.
fn is_c_name(s: &str) -> bool {
    const KEYWORDS: &[&str] = &[
        "auto", "bool", "break", "case", "char", "const", "continue", "default", "do", "double", "else", "enum", "extern", "false", "float", "for", "goto",
        "if", "inline", "int", "long", "register", "restrict", "return", "short", "signed", "sizeof", "static", "struct", "switch", "true", "typedef", "union",
        "unsigned", "void", "volatile", "while",
    ];
    s.bytes().next().is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
        && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
        && !KEYWORDS.contains(&s)
}

/// The renames that can go into this code, and the person's names that can't: one that isn't a C
/// name (`handle // note` would turn the rest of a line into a comment), one that another name in
/// the code already is, or one the person gave two addresses that both appear here (each would
/// then name two things). Only names that appear are considered.
fn renames_for_code(texts: &[&str], renames: &Renames) -> (HashMap<String, String>, Vec<String>) {
    let words: std::collections::HashSet<&str> = texts
        .iter()
        .flat_map(|t| c_pieces(t))
        .filter_map(|p| match p {
            Piece::Word(w) => Some(w),
            Piece::Text(_) => None,
        })
        .collect();
    let present: Vec<(&String, &String, u64)> =
        renames.iter().filter(|(from, _)| words.contains(from.as_str())).map(|(from, (to, at))| (from, to, *at)).collect();
    let mut places: HashMap<&str, std::collections::HashSet<u64>> = HashMap::new();
    for (_, to, at) in &present {
        places.entry(to.as_str()).or_default().insert(*at);
    }
    let (mut ok, mut skipped) = (HashMap::new(), Vec::new());
    for (from, to, _) in present {
        let one_place = places.get(to.as_str()).is_some_and(|p| p.len() == 1);
        if is_c_name(to) && one_place && (!words.contains(to.as_str()) || to == from) {
            ok.insert(from.clone(), to.clone());
        } else if !skipped.contains(to) {
            skipped.push(to.clone());
        }
    }
    skipped.sort();
    (ok, skipped)
}

fn build_evidence(
    ctx: &Ctx<'_>,
    provider: &dyn DeepDecompiler,
    df: DeepFunction,
    rebase: ghidra::Rebase,
    renames: &Renames,
    params: serde_json::Value,
    extra: serde_json::Map<String, serde_json::Value>,
) -> Result<ToolOutput, ToolError> {
    let subject = ctx.session.active()?.target.subject();
    let env = Environment {
        clean_room: false,
        engine: provider.engine().to_string(),
        engine_version: provider.engine_version(),
        host: host_triple(),
        language_id: provider.language_id(),
    };
    let line_count = df.pseudocode.as_deref().map(|p| p.lines().count()).unwrap_or(0);
    // The entry as every other tool gives it; Ghidra's own only when it differs.
    let entry = rebase.from_engine(df.entry);
    // The names the person set, in place of Ghidra's own: as set in the function field and the
    // summary, and in the code wherever they can stand as C names.
    // By the function's address first: Ghidra may call it by a symbol the renames leave out
    // (`sub_…`), and then that name of Ghidra's is renamed in the code too.
    let by_address = ctx.session.active()?.annotations.names.get(&entry).cloned();
    let mut renames = renames.clone();
    if let Some(n) = &by_address {
        renames.entry(df.name.clone()).or_insert_with(|| (n.clone(), entry));
    }
    let name = by_address.or_else(|| renames.get(&df.name).map(|(n, _)| n.clone())).unwrap_or_else(|| df.name.clone());
    let texts: Vec<&str> = [Some(df.name.as_str()), df.signature.as_deref(), df.pseudocode.as_deref()].into_iter().flatten().collect();
    let (in_code, not_in_code) = renames_for_code(&texts, &renames);
    let signature = df.signature.as_deref().map(|s| rename_identifiers(s, &in_code));
    let pseudocode = df.pseudocode.as_deref().map(|p| rename_identifiers(p, &in_code));
    // Locals by the person's names (also when Ghidra's analysis didn't take them), and guesses said.
    let (pseudocode, guesses) = match pseudocode {
        Some(p) => {
            let (p, g) = with_names(&p, entry, &ctx.session.active()?.annotations);
            (Some(p), g)
        }
        None => (None, Vec::new()),
    };
    let renamed = name != df.name || signature != df.signature || pseudocode != df.pseudocode;
    // A long function in pages, as the built-in path does.
    let count = |k: &str| params.get(k).and_then(serde_json::Value::as_u64).and_then(|n| usize::try_from(n).ok());
    let (pseudocode, page) = match pseudocode {
        Some(p) => {
            let (text, meta) = super::native_function::page_lines(&p, count("offset"), count("limit"));
            (Some(text), meta)
        }
        None => (None, serde_json::Map::new()),
    };
    let mut result = serde_json::json!({
        "function": name,
        "entry": format!("{entry:#x}"),
        "signature": signature,
        "pseudo_code": pseudocode,
        "engine": provider.engine(),
        "guessed_names": guesses,
    });
    if !rebase.is_identity() {
        result["engine_entry"] = serde_json::json!(format!("{:#x}", df.entry));
    }
    if let Some(r) = result.as_object_mut() {
        r.extend(extra);
        r.extend(page);
    }
    let mut e = EvidenceBuilder::new("native_function_pseudocode", subject, env)
        .params(params)
        .result(result)
        .summary(format!("Pseudo-C for {name} from the Deep engine ({line_count} lines)."))
        // Deep decompilation is derived by a mature external engine: stronger than the built-in
        // inferred lifter, but still a reading aid rather than source.
        .confidence(Confidence::Derived)
        .target_content(true)
        .limitation(Limitation::new("deep_engine", "the pseudo-C comes from the external Deep engine (Ghidra), not the original source"))
        .location(Location::address(entry));
    if !rebase.is_identity() {
        e = e.limitation(Limitation::new(
            "engine_rebased",
            format!(
                "Ghidra loaded this program at {:#x}, not where the built-in engine reads it ({:#x}); entry is the built-in address, engine_entry Ghidra's, and the addresses in Ghidra's names inside the pseudo-C (FUN_…, DAT_…) are Ghidra's",
                rebase.theirs(),
                rebase.ours(),
            ),
        ));
    }
    if renamed {
        e = e.limitation(Limitation::new(
            "user_names_applied",
            "the names you set replace Ghidra's own in this pseudo-C, matched by the name Ghidra gives each address (its FUN_/DAT_/LAB_ name or the program's symbol)",
        ));
    }
    if !not_in_code.is_empty() {
        e = e.limitation(Limitation::new(
            "user_names_not_in_code",
            format!(
                "Ghidra's own name is kept in the code for these names you set, because they aren't C names or the code already uses them for something else: {}",
                not_in_code.join(", ")
            ),
        ));
    }
    if df.created {
        e = e.limitation(Limitation::new(
            "made_on_demand",
            "Ghidra's analysis had no function here, so it made one starting at this address (for this session, never saved); its bounds come from following the code from there",
        ));
    }
    Ok(ToolOutput::evidence(e.build()?))
}

#[cfg(test)]
mod tests {
    use super::super::native_common::test_support::*;
    use super::*;
    use craft_anything_testkit as tk;
    use serde_json::json;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// A deep engine that loaded the program at `base`, not where its headers say, as Ghidra does
    /// with a position-independent ELF: it knows only its own addresses, and remembers the last
    /// one it was asked for.
    struct Moved {
        base: u64,
        asked: AtomicU64,
    }

    impl DeepDecompiler for Moved {
        fn engine(&self) -> &'static str {
            "ghidra"
        }
        fn engine_version(&self) -> Option<String> {
            Some("test".into())
        }
        fn image_base(&self) -> Option<u64> {
            Some(self.base)
        }
        fn decompile(&self, entry: u64) -> Result<Option<DeepFunction>, ghidra::GhidraError> {
            self.asked.store(entry, Ordering::SeqCst);
            if entry < self.base {
                return Err(ghidra::GhidraError::Bridge { code: "not_found".into(), message: "the address is not in executable memory".into() });
            }
            let pseudocode = Some(format!("int FUN_{entry:08x}(void) {{ return 0; }}"));
            Ok(Some(DeepFunction { entry, name: format!("FUN_{entry:08x}"), signature: None, pseudocode, created: false }))
        }
        fn list_functions(&self) -> Result<Vec<DeepFunction>, ghidra::GhidraError> {
            Ok(Vec::new())
        }
    }

    #[test]
    fn a_function_named_in_our_addresses_reaches_an_engine_that_loaded_the_program_elsewhere() {
        let (elf, l) = tk::elf64(tk::ElfArch::X86_64, true);
        let e = engine_with("prog", &elf);
        const SHIFT: u64 = 0x10_0000;
        let moved = Arc::new(Moved { base: tk::ELF_BASE + SHIFT, asked: AtomicU64::new(0) });
        {
            let mut s = e.session();
            s.settings.deep_mode = true;
            let provider: Arc<dyn DeepDecompiler> = moved.clone();
            s.active_mut().unwrap().ext.insert(Arc::new(DeepSlot { provider: Ok(provider) }));
        }
        // By name: the engine is asked for its own address, and the answer is in ours.
        let r = call(&e, "native_function_pseudocode", json!({"function": "main"}));
        assert_eq!(r["environment"]["engine"], "ghidra", "{r}");
        assert_eq!(moved.asked.load(Ordering::SeqCst), l.code_va + SHIFT);
        assert_eq!(r["result"]["entry"], format!("{:#x}", l.code_va));
        assert_eq!(r["result"]["engine_entry"], format!("{:#x}", l.code_va + SHIFT));
        let why = r["limitations"].as_array().unwrap().iter().find(|x| x["code"] == "engine_rebased").expect("says the addresses were moved");
        assert!(why.to_string().contains(&format!("{:#x}", tk::ELF_BASE + SHIFT)), "{why}");
        // A name Ghidra made carries Ghidra's address: passed on as it is. (A suffix with a hex
        // letter: one of only digits is read as decimal until #318 is fixed.)
        let ghidra_name = format!("FUN_{:08x}", l.code_va + SHIFT + 0x7a00);
        let r = call(&e, "native_function_pseudocode", json!({"function": ghidra_name}));
        assert_eq!(moved.asked.load(Ordering::SeqCst), l.code_va + SHIFT + 0x7a00);
        assert_eq!(r["result"]["entry"], format!("{:#x}", l.code_va + 0x7a00));
    }

    /// A deep engine that disassembles at any address, as Ghidra makes a function on demand.
    struct Lister {
        asked: AtomicU64,
    }

    impl DeepDecompiler for Lister {
        fn engine(&self) -> &'static str {
            "ghidra"
        }
        fn engine_version(&self) -> Option<String> {
            Some("test".into())
        }
        fn image_base(&self) -> Option<u64> {
            Some(tk::ELF_BASE)
        }
        fn decompile(&self, _entry: u64) -> Result<Option<DeepFunction>, ghidra::GhidraError> {
            Ok(None)
        }
        fn list_functions(&self) -> Result<Vec<DeepFunction>, ghidra::GhidraError> {
            Ok(Vec::new())
        }
        fn disassemble(&self, entry: u64) -> Result<Option<serde_json::Value>, ghidra::GhidraError> {
            self.asked.store(entry, Ordering::SeqCst);
            Ok(Some(
                json!({"name": format!("FUN_{entry:08x}"), "instructions": [{"address": format!("0x{entry:x}"), "bytes": "7360", "text": "csrrw sp,sscratch,sp"}]}),
            ))
        }
    }

    /// xv6's kernelvec is hand-written assembly with no function symbol, in code the built-in
    /// engine didn't decode then (RISC-V): asked for it by address, the disassembler refused ("No
    /// function named or at 0x80005550") before Ghidra, which makes a function there, was asked.
    #[test]
    fn an_address_with_no_function_is_disassembled_by_the_deep_engine() {
        let (mut elf, l) = tk::elf64(tk::ElfArch::X86_64, true);
        elf[18..20].copy_from_slice(&0x7fffu16.to_le_bytes());
        let e = engine_with("kernel", &elf);
        let lister = Arc::new(Lister { asked: AtomicU64::new(0) });
        let stub = l.code_va + 0x7000;
        let at = format!("{stub:#x}");
        // With no deep engine to ask, it says so (and how to get one), not that nothing is there.
        let err = call_err(&e, "native_function_disassemble", json!({"function": at}));
        assert!(err.message.contains("the deep engine couldn't list it"), "{}", err.message);
        {
            let mut s = e.session();
            s.settings.deep_mode = true;
            let provider: Arc<dyn DeepDecompiler> = lister.clone();
            s.active_mut().unwrap().ext.insert(Arc::new(DeepSlot { provider: Ok(provider) }));
        }
        let r = call(&e, "native_function_disassemble", json!({"function": at}));
        assert_eq!(lister.asked.load(Ordering::SeqCst), stub);
        assert!(r["result"]["assembly"].as_str().unwrap().contains("csrrw sp,sscratch,sp"), "{r}");
        assert_eq!(r["result"]["entry"], at);
        // A name that isn't there is still refused with its suggestions, not sent on.
        let err = call_err(&e, "native_function_disassemble", json!({"function": "kernelvec"}));
        assert!(err.message.contains("No function named or at kernelvec"), "{}", err.message);
    }

    /// A deep engine that loaded the program elsewhere and records what it's told about the program.
    struct Told {
        base: u64,
        told: craft_anything_platform::sync::Mutex<Vec<serde_json::Value>>,
    }

    impl DeepDecompiler for Told {
        fn engine(&self) -> &'static str {
            "ghidra"
        }
        fn engine_version(&self) -> Option<String> {
            Some("test".into())
        }
        fn image_base(&self) -> Option<u64> {
            Some(self.base)
        }
        fn decompile(&self, entry: u64) -> Result<Option<DeepFunction>, ghidra::GhidraError> {
            let pseudocode = Some("int f(int param_1) { return param_1 + g_score; }".to_string());
            Ok(Some(DeepFunction { entry, name: format!("FUN_{entry:08x}"), signature: None, pseudocode, created: false }))
        }
        fn list_functions(&self) -> Result<Vec<DeepFunction>, ghidra::GhidraError> {
            Ok(Vec::new())
        }
        fn apply_symbols(&self, symbols: &serde_json::Value) -> Result<serde_json::Value, ghidra::GhidraError> {
            self.told.lock().unwrap().push(symbols.clone());
            Ok(json!({"names": symbols["names"].as_array().map_or(0, Vec::len), "errors": []}))
        }
    }

    /// A person decompiling names what they've worked out and puts it back into the decompiler,
    /// so what uses it reads more clearly. Names, structs, types and locals reach a running Ghidra
    /// in its own addresses, a guessed name is said to be one, and locals read by their names.
    #[test]
    fn names_structs_types_and_locals_reach_ghidra_and_guesses_are_said() {
        let (elf, l) = tk::elf64(tk::ElfArch::X86_64, true);
        let e = engine_with("prog", &elf);
        const SHIFT: u64 = 0x10_0000;
        let told = Arc::new(Told { base: tk::ELF_BASE + SHIFT, told: craft_anything_platform::sync::Mutex::new(Vec::new()) });
        {
            let mut s = e.session();
            s.settings.deep_mode = true;
            let provider: Arc<dyn DeepDecompiler> = told.clone();
            s.active_mut().unwrap().ext.insert(Arc::new(DeepSlot { provider: Ok(provider) }));
        }
        let helper = format!("{:#x}", l.code_va + tk::x64::HELPER);
        let r = call(&e, "native_name_set", json!({"address": helper, "name": "g_score", "confidence": "guess", "evidence": "only read in main"}));
        assert_eq!(r["result"]["ghidra"]["names"], 1, "{r}");
        let last = told.told.lock().unwrap().last().cloned().unwrap();
        assert_eq!(last["names"][0]["address"], format!("{:#x}", l.code_va + tk::x64::HELPER + SHIFT), "in Ghidra's addresses");
        call(
            &e,
            "native_struct_define",
            json!({"name": "Player", "size": 8, "fields": [{"name": "health", "offset": 0, "type": "short"}, {"name": "pos", "offset": 2, "type": "short", "count": 2}]}),
        );
        call(&e, "native_type_apply", json!({"address": helper, "type": "Player"}));
        call(&e, "native_variable_rename", json!({"function": "main", "from": "param_1", "to": "lives"}));
        let last = told.told.lock().unwrap().last().cloned().unwrap();
        assert_eq!(last["structs"][0]["name"], "Player");
        assert_eq!(last["structs"][0]["fields"][1]["count"], 2);
        assert_eq!(last["types"][0]["type"], "Player");
        assert_eq!(last["locals"][0]["to"], "lives");
        let r = call(&e, "native_function_pseudocode", json!({"function": "main"}));
        let code = r["result"]["pseudo_code"].as_str().unwrap();
        assert!(code.starts_with("// Guessed names, not confirmed: g_score\n"), "{code}");
        assert!(code.contains("int lives") || code.contains("(int lives)"), "the local reads by its name: {code}");
        assert_eq!(r["result"]["guessed_names"], json!(["g_score"]));
        // Wrong input is refused, not kept.
        assert!(call_err(&e, "native_type_apply", json!({"address": helper, "type": "Nope"})).message.contains("Nope"));
        assert!(
            call_err(&e, "native_struct_define", json!({"name": "Bad", "size": 4, "fields": [{"name": "x", "offset": 9, "type": "int"}]}))
                .message
                .contains("offset")
        );
        assert!(call_err(&e, "native_variable_rename", json!({"function": "main", "from": "param 1", "to": "x"})).message.contains("letters"));
        // A name made sure again is no longer a guess.
        call(&e, "native_name_set", json!({"address": helper, "name": "g_score", "confidence": "confirmed"}));
        let r = call(&e, "native_function_pseudocode", json!({"function": "main"}));
        assert!(!r["result"]["pseudo_code"].as_str().unwrap().starts_with("// Guessed"));
        // Clearing everything still tells Ghidra, with an empty set, so its analysis drops them too.
        call(&e, "native_name_set", json!({"address": helper, "name": ""}));
        call(&e, "native_type_apply", json!({"address": helper, "type": ""}));
        let r = call(&e, "native_variable_rename", json!({"function": "main", "from": "param_1", "to": ""}));
        assert!(r["result"]["ghidra"].is_object(), "{r}");
        let last = told.told.lock().unwrap().last().cloned().unwrap();
        assert_eq!(
            (last["names"].as_array().map(Vec::len), last["types"].as_array().map(Vec::len), last["locals"].as_array().map(Vec::len)),
            (Some(0), Some(0), Some(0))
        );
    }

    /// A deep engine at our base that gives the same answer for every function: Ghidra's view of
    /// `main`, calling `helper` by its symbol.
    struct Symbols;

    impl DeepDecompiler for Symbols {
        fn engine(&self) -> &'static str {
            "ghidra"
        }
        fn engine_version(&self) -> Option<String> {
            Some("test".into())
        }
        fn image_base(&self) -> Option<u64> {
            Some(tk::ELF_BASE)
        }
        fn decompile(&self, entry: u64) -> Result<Option<DeepFunction>, ghidra::GhidraError> {
            let pseudocode = Some(
                "int main(void) {
  return helper(5) + helper_count + my_helper();
}"
                .into(),
            );
            Ok(Some(DeepFunction { entry, name: "main".into(), signature: Some("int main(void)".into()), pseudocode, created: false }))
        }
        fn list_functions(&self) -> Result<Vec<DeepFunction>, ghidra::GhidraError> {
            Ok(Vec::new())
        }
    }

    fn with_deep(e: &crate::Engine, provider: Arc<dyn DeepDecompiler>) {
        let mut s = e.session();
        s.settings.deep_mode = true;
        s.active_mut().unwrap().ext.insert(Arc::new(DeepSlot { provider: Ok(provider) }));
    }

    #[test]
    fn ghidra_pseudo_code_uses_the_names_the_person_set_for_its_own_names() {
        let (elf, l) = tk::elf64(tk::ElfArch::X86_64, true);
        let e = engine_with("prog", &elf);
        const SHIFT: u64 = 0x10_0000;
        with_deep(&e, Arc::new(Moved { base: tk::ELF_BASE + SHIFT, asked: AtomicU64::new(0) }));
        call(&e, "native_name_set", json!({"address": format!("{:#x}", l.code_va), "name": "start_here"}));
        // Ghidra calls it FUN_<its own address>: that name is replaced, in the code too.
        for asked in ["main", "start_here"] {
            let r = call(&e, "native_function_pseudocode", json!({"function": asked}));
            assert_eq!(r["environment"]["engine"], "ghidra", "{r}");
            assert_eq!(r["result"]["function"], "start_here", "{r}");
            assert_eq!(r["result"]["pseudo_code"], "int start_here(void) { return 0; }");
            assert_eq!(r["summary"], "Pseudo-C for start_here from the Deep engine (1 lines).");
            assert!(r["limitations"].as_array().unwrap().iter().any(|x| x["code"] == "user_names_applied"), "{r}");
        }
    }

    #[test]
    fn ghidra_pseudo_code_uses_the_names_the_person_set_for_the_programs_symbols() {
        let (elf, _) = tk::elf64(tk::ElfArch::X86_64, true);
        let e = engine_with("prog", &elf);
        with_deep(&e, Arc::new(Symbols));
        let helper = call(&e, "native_function_show", json!({"function": "helper"}))["result"]["entry"].as_str().unwrap().to_string();
        let r = call(&e, "native_function_pseudocode", json!({"function": "main"}));
        assert!(!r["limitations"].as_array().unwrap().iter().any(|x| x["code"] == "user_names_applied"), "nothing named yet: {r}");
        call(&e, "native_name_set", json!({"address": helper, "name": "add_up"}));
        let r = call(&e, "native_function_pseudocode", json!({"function": "main"}));
        // Whole names only: `helper_count` and `my_helper` are other names.
        assert_eq!(
            r["result"]["pseudo_code"],
            "int main(void) {
  return add_up(5) + helper_count + my_helper();
}",
            "{r}"
        );
        assert_eq!(r["result"]["function"], "main");
    }

    #[test]
    fn a_name_that_cant_stand_in_c_or_clashes_stays_out_of_the_code() {
        let (elf, _) = tk::elf64(tk::ElfArch::X86_64, true);
        let e = engine_with("prog", &elf);
        with_deep(&e, Arc::new(Symbols));
        let helper = call(&e, "native_function_show", json!({"function": "helper"}))["result"]["entry"].as_str().unwrap().to_string();
        let main = call(&e, "native_function_show", json!({"function": "main"}))["result"]["entry"].as_str().unwrap().to_string();
        let original = "int main(void) {\n  return helper(5) + helper_count + my_helper();\n}";
        let not_in_code = |r: &serde_json::Value| {
            r["limitations"].as_array().unwrap().iter().find(|x| x["code"] == "user_names_not_in_code").map(|x| x["message"].as_str().unwrap().to_string())
        };
        // Not a C name: the code keeps Ghidra's name, the function field and summary show the person's.
        call(&e, "native_name_set", json!({"address": main, "name": "entry // note"}));
        let r = call(&e, "native_function_pseudocode", json!({"function": "main"}));
        assert_eq!(r["result"]["pseudo_code"], original, "{r}");
        assert_eq!(r["result"]["function"], "entry // note");
        assert_eq!(r["summary"], "Pseudo-C for entry // note from the Deep engine (3 lines).");
        assert!(not_in_code(&r).is_some_and(|m| m.contains("entry // note")), "{r}");
        // A name the code already uses for something else would name two things: left out too.
        call(&e, "native_name_set", json!({"address": main, "name": ""}));
        call(&e, "native_name_set", json!({"address": helper, "name": "helper_count"}));
        let r = call(&e, "native_function_pseudocode", json!({"function": "main"}));
        assert_eq!(r["result"]["pseudo_code"], original, "{r}");
        assert!(not_in_code(&r).is_some_and(|m| m.contains("helper_count")), "{r}");
        // One name given to two addresses that both appear would name two things: left out.
        call(&e, "native_name_set", json!({"address": helper, "name": "init"}));
        call(&e, "native_name_set", json!({"address": main, "name": "init"}));
        let r = call(&e, "native_function_pseudocode", json!({"function": "main"}));
        assert_eq!(r["result"]["pseudo_code"], original, "{r}");
        assert_eq!(r["result"]["function"], "init");
        assert!(not_in_code(&r).is_some_and(|m| m.contains("init")), "{r}");
        call(&e, "native_name_set", json!({"address": main, "name": ""}));
        // A C keyword isn't a name either.
        call(&e, "native_name_set", json!({"address": helper, "name": "return"}));
        let r = call(&e, "native_function_pseudocode", json!({"function": "main"}));
        assert_eq!(r["result"]["pseudo_code"], original, "{r}");
    }

    /// A deep engine that calls every function by a program symbol starting with `sub_`, which the
    /// name matching leaves out.
    struct SubNamed;

    impl DeepDecompiler for SubNamed {
        fn engine(&self) -> &'static str {
            "ghidra"
        }
        fn engine_version(&self) -> Option<String> {
            Some("test".into())
        }
        fn image_base(&self) -> Option<u64> {
            Some(tk::ELF_BASE)
        }
        fn decompile(&self, entry: u64) -> Result<Option<DeepFunction>, ghidra::GhidraError> {
            let pseudocode = Some("int sub_parse(void) { return 0; }".into());
            Ok(Some(DeepFunction { entry, name: "sub_parse".into(), signature: None, pseudocode, created: false }))
        }
        fn list_functions(&self) -> Result<Vec<DeepFunction>, ghidra::GhidraError> {
            Ok(Vec::new())
        }
    }

    #[test]
    fn the_name_set_for_a_function_is_found_by_its_address() {
        let (elf, l) = tk::elf64(tk::ElfArch::X86_64, true);
        let e = engine_with("prog", &elf);
        with_deep(&e, Arc::new(SubNamed));
        call(&e, "native_name_set", json!({"address": format!("{:#x}", l.code_va), "name": "parse_args"}));
        let r = call(&e, "native_function_pseudocode", json!({"function": "parse_args"}));
        assert_eq!(r["result"]["function"], "parse_args", "{r}");
        assert_eq!(r["summary"], "Pseudo-C for parse_args from the Deep engine (1 lines).");
        assert_eq!(r["result"]["pseudo_code"], "int parse_args(void) { return 0; }", "and in the code");
    }

    #[test]
    fn identifiers_are_renamed_whole() {
        let renames: HashMap<String, String> = [("check_key".to_string(), "verify".to_string()), ("FUN_00101160".to_string(), "go".to_string())].into();
        assert_eq!(
            rename_identifiers("if (check_key(x) && check_key_v2() && !my_check_key) FUN_00101160(\"check_key\");", &renames),
            "if (verify(x) && check_key_v2() && !my_check_key) go(\"check_key\");"
        );
        assert_eq!(rename_identifiers("check_key", &renames), "verify");
        // A struct field of the same name is another thing.
        assert_eq!(
            rename_identifiers("check_key(p->check_key, s.check_key, p -> check_key, s . check_key, 1.5);", &renames),
            "verify(p->check_key, s.check_key, p -> check_key, s . check_key, 1.5);"
        );
        assert_eq!(rename_identifiers("A::check_key(); B::check_key(); check_key();", &renames), "A::check_key(); B::check_key(); verify();");
        // Comments are kept as they are, and a quote inside one doesn't hide the code after it.
        assert_eq!(
            rename_identifiers("// don't check_key here\ncheck_key(); /* it's check_key */ check_key(0x1f);", &renames),
            "// don't check_key here\nverify(); /* it's check_key */ verify(0x1f);"
        );
        assert_eq!(rename_identifiers("x = 10check_key; /* never closed check_key", &renames), "x = 10check_key; /* never closed check_key");
        assert_eq!(rename_identifiers(r#"puts("a \" check_key"); c = '\''; check_key();"#, &renames), r#"puts("a \" check_key"); c = '\''; verify();"#);
        assert_eq!(rename_identifiers("", &renames), "");
        assert_eq!(rename_identifiers("été check_key", &renames), "été verify");
    }

    #[test]
    fn an_engine_at_our_base_gets_our_addresses_unchanged() {
        let (elf, l) = tk::elf64(tk::ElfArch::X86_64, true);
        let e = engine_with("prog", &elf);
        let same = Arc::new(Moved { base: tk::ELF_BASE, asked: AtomicU64::new(0) });
        {
            let mut s = e.session();
            s.settings.deep_mode = true;
            let provider: Arc<dyn DeepDecompiler> = same.clone();
            s.active_mut().unwrap().ext.insert(Arc::new(DeepSlot { provider: Ok(provider) }));
        }
        let r = call(&e, "native_function_pseudocode", json!({"function": "main"}));
        assert_eq!(same.asked.load(Ordering::SeqCst), l.code_va);
        assert_eq!(r["result"]["entry"], format!("{:#x}", l.code_va));
        assert!(r["result"].get("engine_entry").is_none(), "{r}");
        assert!(!r["limitations"].as_array().unwrap().iter().any(|x| x["code"] == "engine_rebased"));
    }
}

#[cfg(test)]
mod reference_tests {
    use super::super::native_common::test_support::*;
    use super::*;
    use craft_anything_testkit as tk;
    use serde_json::json;
    use std::sync::atomic::{AtomicU64, Ordering};

    const SHIFT: u64 = 0x10_0000;

    /// A deep engine that loaded the program 1 MiB higher and knows two references to any address:
    /// a call from inside `helper`'s body and a read from outside any function, or none at all.
    struct Referrer {
        helper: u64,
        asked: AtomicU64,
        named: craft_anything_platform::sync::Mutex<Vec<String>>,
        none: bool,
    }

    impl DeepDecompiler for Referrer {
        fn engine(&self) -> &'static str {
            "ghidra"
        }
        fn engine_version(&self) -> Option<String> {
            Some("test".into())
        }
        fn image_base(&self) -> Option<u64> {
            Some(tk::ELF_BASE + SHIFT)
        }
        fn decompile(&self, _entry: u64) -> Result<Option<DeepFunction>, ghidra::GhidraError> {
            Ok(None)
        }
        fn list_functions(&self) -> Result<Vec<DeepFunction>, ghidra::GhidraError> {
            Ok(Vec::new())
        }
        fn references(&self, address: u64, name: Option<&str>, entries: &[(u64, u64)]) -> Result<Option<serde_json::Value>, ghidra::GhidraError> {
            self.asked.store(address, Ordering::SeqCst);
            // Our functions go with the ask, as ranges in the engine's addresses.
            assert!(entries.iter().any(|(a, b)| *a == self.helper + SHIFT && *b > *a), "{entries:x?}");
            if let Some(n) = name {
                self.named.lock().unwrap().push(n.to_string());
            }
            let theirs = self.helper + SHIFT;
            let refs = if self.none {
                json!([])
            } else {
                json!([
                    {"from": format!("0x{:x}", theirs + 8), "type": "UNCONDITIONAL_CALL", "call": true, "data": false, "function": "FUN_helper", "function_address": format!("0x{theirs:x}")},
                    {"from": format!("ram:{:08x}", theirs + 0x400), "type": "READ", "call": false, "data": true},
                ])
            };
            Ok(Some(
                json!({"address": format!("0x{address:x}"), "references": refs, "truncated": false, "instructions": 1234, "functions": 56, "analysis_cut_short": false, "operand_scan": true, "from_operands": if self.none { 0 } else { 1 }}),
            ))
        }
    }

    /// Code the built-in decoder doesn't read (an unknown machine): references, callers and a
    /// name's references come from the deep engine, moved into our addresses, and an empty answer
    /// says what was searched.
    #[test]
    fn references_to_code_we_dont_decode_come_from_the_deep_engine() {
        let (mut elf, _) = tk::elf64(tk::ElfArch::X86_64, true);
        elf[18..20].copy_from_slice(&0x7fffu16.to_le_bytes());
        let e = engine_with("prog", &elf);
        let helper = call(&e, "native_function_address_show", json!({"function": "helper"}));
        let helper = u64::from_str_radix(helper["result"]["address"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
        // Without a deep engine it says so, not that nothing refers to it.
        let err = call_err(&e, "native_xrefs_list", json!({"address": format!("{helper:#x}")}));
        assert!(err.message.contains("couldn't list its references"), "{}", err.message);
        let referrer = Arc::new(Referrer { helper, asked: AtomicU64::new(0), named: Default::default(), none: false });
        let install = |p: Arc<dyn DeepDecompiler>| {
            let mut s = e.session();
            s.settings.deep_mode = true;
            s.active_mut().unwrap().ext.insert(Arc::new(DeepSlot { provider: Ok(p) }));
        };
        install(referrer.clone());
        let r = call(&e, "native_xrefs_list", json!({"address": format!("{helper:#x}")}));
        assert_eq!(referrer.asked.load(Ordering::SeqCst), helper + SHIFT, "asked in Ghidra's addresses");
        let rows = r["result"]["references_to"].as_array().unwrap();
        assert_eq!(rows.len(), 2, "{r}");
        assert_eq!(rows[0]["from"], format!("{:#x}", helper + 8));
        assert_eq!((rows[0]["kind"].as_str(), rows[0]["function"].as_str()), (Some("call"), Some("helper")), "our name for the caller");
        assert_eq!((rows[1]["from"].as_str(), rows[1]["access"].as_str()), (Some(format!("{:#x}", helper + 0x400).as_str()), Some("read")));
        assert!(r["summary"].as_str().unwrap().contains("by Ghidra's references"), "{r}");
        assert!(r["limitations"].as_array().unwrap().iter().any(|x| x["code"] == "read_from_operands"), "says they came from operands: {r}");
        let reads = call(&e, "native_xrefs_list", json!({"address": format!("{helper:#x}"), "access": "write"}));
        assert_eq!(reads["result"]["total"], 0);
        // Callers: only the call.
        let c = call(&e, "native_function_callers_list", json!({"function": "helper"}));
        assert_eq!(c["result"]["callers"].as_array().unwrap().len(), 1, "{c}");
        // By name.
        let n = call(&e, "native_name_xrefs_list", json!({"name": "helper"}));
        assert_eq!(n["result"]["total"], 2, "{n}");
        // Nothing found: said with what was searched, and not as a sure answer.
        // The symbol's name went with each ask, so the engine finds it in any address space.
        assert_eq!(*referrer.named.lock().unwrap(), ["helper", "helper", "helper", "helper"]);
        install(Arc::new(Referrer { helper, asked: AtomicU64::new(0), named: Default::default(), none: true }));
        let r = call(&e, "native_xrefs_list", json!({"address": format!("{helper:#x}")}));
        let why = r["limitations"].as_array().unwrap().iter().find(|x| x["code"] == "no_references_found").expect("an empty answer says so");
        assert!(why["message"].as_str().unwrap().contains("1234 instructions in 56 functions"), "{why}");
        assert_eq!(r["confidence"], "inferred");
        assert_eq!(r["environment"]["engine"], "ghidra", "the evidence names the engine");
    }
}

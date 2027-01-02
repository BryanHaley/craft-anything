//! The first pass for a program of any processor ([`crate::first`] is the one with a search, for
//! 32-bit Visual C++): every function written, compiled, compared and kept as a file.

use crate::bench::Bench;
use crate::first::{Function, Kind, REPORT, REPORT_VERSION, Report, Totals, spelled};
use crate::maker::Unit;
use crate::mangled::neutral;
use rayon::prelude::*;
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Instant;

/// Write every function of `b`'s program to `out`, with a report.
pub fn write(b: &Bench, out: &Path) -> Result<Report, String> {
    let start = Instant::now();
    std::fs::create_dir_all(out).map_err(|e| format!("{}: {e}", out.display()))?;
    let mut report = Report { version: REPORT_VERSION, ..Report::default() };
    let mut written = b.write()?;
    // One function to a file: the program has each once.
    for w in &mut written {
        if let Some(alone) = w.alone.take() {
            w.text = Ok(alone);
        }
    }
    let units: Vec<Unit> = written.iter().filter_map(|w| Some(Unit { text: w.text.clone().ok()?, cpp: w.plus })).collect();
    let mut made = b.compile(&units).into_iter();
    let with: Vec<_> = written.into_iter().map(|w| (w.text.is_ok().then(|| made.next()).flatten(), w)).collect();
    let none = |_: &str| None;
    let all: Vec<(Function, BTreeMap<String, u32>, Option<String>)> = with
        .into_par_iter()
        .map(|(made, w)| {
            let e = w.entry;
            let size = b.any.laid.extent(e);
            let mut f = Function {
                entry: e,
                source: format!("{e:08x}.{}", if w.plus { "cpp" } else { "c" }),
                symbol: String::new(),
                kind: Kind::Failed,
                end: e + size,
                copies: BTreeMap::new(),
                matched: 0,
                alike: 0,
                out_of: 0,
                instructions: 0,
                error: String::new(),
            };
            let (text, made) = match (w.text, made) {
                (Ok(t), Some(Ok(m))) => (t, m),
                (Ok(t), m) => {
                    f.error = m.and_then(Result::err).unwrap_or_else(|| "not compiled".into());
                    return (f, BTreeMap::new(), Some(t));
                }
                (Err(why), _) => {
                    f.error = why;
                    return (f, BTreeMap::new(), None);
                }
            };
            let names = b.names(e, &made);
            let own = made.functions.iter().find(|g| b.any.address_of(&g.name, Some(e)) == Some(e));
            let Some(own) = own else {
                f.error = "its object doesn't have it".into();
                return (f, names, Some(text));
            };
            // One whose name holds no address goes by all of it, with its class.
            let name = neutral(&own.name).unwrap_or_else(|| own.name.clone());
            f.symbol = if crate::score::address_in(&name).is_some() { spelled(&name).to_string() } else { name };
            let made = b.placed(e, made, &none);
            if let Some(n) = b.near(e, &made) {
                f.kind = if n.exact { Kind::Exact } else { Kind::Near };
                f.instructions = n.instructions as u32;
                f.out_of = f.instructions.max(1);
                f.alike = matched(n.share, n.exact, f.out_of);
                f.matched = f.alike;
            }
            (f, names, Some(text))
        })
        .collect();
    for (f, names, text) in all {
        if let Some(t) = text {
            std::fs::write(out.join(&f.source), t).map_err(|e| format!("{}: {e}", f.source))?;
        }
        if f.kind != Kind::Failed {
            report.symbols.extend(names);
        }
        report.functions.push(f);
    }
    report.functions.sort_by_key(|f| f.entry);
    report.totals = Totals::of(&report.functions);
    report.seconds = start.elapsed().as_secs();
    let bytes = serde_json::to_vec_pretty(&report).map_err(|e| e.to_string())?;
    std::fs::write(out.join(REPORT), bytes).map_err(|e| e.to_string())?;
    Ok(report)
}

/// A share of a function's instructions as so many of them: all only for an exact one.
pub fn matched(share: f64, exact: bool, out_of: u32) -> u32 {
    if exact { out_of } else { ((share * f64::from(out_of)) as u32).min(out_of.saturating_sub(1)) }
}

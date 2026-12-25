//! When a file was made: no compiler that came out later can have made it.

use chrono::{DateTime, Datelike, NaiveDate};
use serde::Serialize;
use std::time::SystemTime;

/// What Borland's linkers put in every program they make.
const BORLAND: u32 = 0x2a42_5e19;
/// The kind of debug entry that says a hash is where the time would be.
const REPEATABLE: u32 = 16;
/// Before this there was no Windows; archives without dates give their files 1970 or 1980.
const FIRST: i32 = 1985;

/// A day, as `1998`, `1998-06` or `1998-06-17`, and what says so.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Made {
    pub date: String,
    /// `stated`, `linker` for what the linker wrote in the file, `file` for the file's own times.
    pub from: &'static str,
}

impl Made {
    /// A date someone states: a year, with the month and the day when they're known.
    pub fn stated(date: &str) -> Result<Self, String> {
        let whole = match date.len() {
            4 => format!("{date}-01-01"),
            7 => format!("{date}-01"),
            _ => date.to_string(),
        };
        NaiveDate::parse_from_str(&whole, "%Y-%m-%d").map_err(|_| format!("{date:?} isn't a date written as 1998, 1998-06 or 1998-06-17"))?;
        Ok(Self { date: date.into(), from: "stated" })
    }

    /// Whether something from `since` was there by then. What isn't said of either is taken to fit.
    pub fn allows(&self, since: &str) -> bool {
        let n = since.len().min(self.date.len());
        since.get(..n) <= self.date.get(..n)
    }
}

fn day(seconds: i64, from: &'static str, now: SystemTime) -> Option<Made> {
    let d = DateTime::from_timestamp(seconds, 0)?;
    (d.year() >= FIRST && d <= DateTime::<chrono::Utc>::from(now)).then(|| Made { date: d.format("%Y-%m-%d").to_string(), from })
}

/// When the linker of a Windows program or object says it was made; an error says why what's
/// there is no date.
fn linked(b: &[u8], now: SystemTime) -> Option<Result<Made, &'static str>> {
    let get = |at: usize, n: usize| Some(b.get(at..at.checked_add(n)?)?.iter().rev().fold(0u32, |a, x| a << 8 | u32::from(*x)));
    let program = b.starts_with(b"MZ");
    let head = if program {
        let at = get(0x3c, 4)? as usize;
        if b.get(at..at + 4)? != b"PE\0\0" {
            return None;
        }
        at + 4
    } else if matches!(get(0, 2)?, 0x14c | 0x8664 | 0x1c0 | 0x1c4 | 0xaa64) {
        0
    } else {
        return None;
    };
    let time = get(head + 4, 4)?;
    let options = head + 20;
    let entries = options + if get(options, 2) == Some(0x20b) { 112 } else { 96 };
    let repeatable = || -> Option<bool> {
        let (at, size) = (get(entries + 48, 4)?, get(entries + 52, 4)?);
        let first = options + get(head + 16, 2)? as usize;
        let section = (0..get(head + 2, 2)? as usize)
            .map(|k| first + 40 * k)
            .find(|s| get(s + 12, 4).is_some_and(|v| (v..v.saturating_add(get(s + 16, 4).unwrap_or(0))).contains(&at)))?;
        let from = (get(section + 20, 4)? + at - get(section + 12, 4)?) as usize;
        Some((0..size as usize / 28).any(|k| get(from + 28 * k + 12, 4) == Some(REPEATABLE)))
    };
    Some(match time {
        0 | u32::MAX => Err("the linker left its date out"),
        BORLAND => Err("its linker writes the same date in every program"),
        _ if program && repeatable() == Some(true) => Err("the linker wrote a hash where its date would be"),
        t => day(i64::from(t), "linker", now).ok_or("what the linker wrote for a date is none it could be"),
    })
}

/// When a file was made at the latest, and what there is to say of that. `times` are those its
/// file system has for it, `now` the time to take for the present.
pub fn made(bytes: &[u8], times: &[SystemTime], now: SystemTime) -> (Option<Made>, Vec<String>) {
    let seconds = |t: &SystemTime| t.duration_since(SystemTime::UNIX_EPOCH).ok().and_then(|d| i64::try_from(d.as_secs()).ok());
    let file = times.iter().filter_map(|t| day(seconds(t)?, "file", now)).min_by(|a, b| a.date.cmp(&b.date));
    let mut said = Vec::new();
    match linked(bytes, now) {
        Some(Ok(l)) => {
            // One of the two is wrong then: the later rules out less.
            if let Some(f) = file.filter(|f| f.date < l.date) {
                said.push(format!("its file is from {}, before the linker says it was made: one of the two dates is wrong", f.date));
            }
            (Some(l), said)
        }
        other => {
            if let Some(Err(why)) = other {
                said.push(why.to_string());
            }
            (file, said)
        }
    }
}

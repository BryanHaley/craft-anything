//! What says when a file was made.

use craft_anything_decompile::dated::{Made, made};
use std::time::{Duration, SystemTime};

/// A Windows object made at that time, in seconds.
fn object(time: u32) -> Vec<u8> {
    let mut b = vec![0x4c, 0x01, 1, 0];
    b.extend(time.to_le_bytes());
    b.resize(64, 0);
    b
}

fn at(seconds: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
}

const DAY: u64 = 86_400;
/// Some day in 1999.
const THEN: u64 = 10_600 * DAY;
const NOW: u64 = 20_000 * DAY;

#[test]
fn the_linkers_date_counts_for_more_than_the_files() {
    let linker = |time: u64, file: u64| made(&object(time as u32), &[at(file)], at(NOW)).0.expect("a date");
    // Copied later, or with a wrong clock earlier: the linker's is the one.
    assert_eq!(linker(THEN, THEN + 900 * DAY), linker(THEN, THEN - 900 * DAY));
    assert!(linker(THEN, NOW).date < linker(THEN + 400 * DAY, NOW).date);
}

#[test]
fn a_date_that_is_none_is_not_taken_for_one() {
    let file = made(b"no program", &[at(THEN)], at(NOW)).0;
    // None at all, Borland's own, one that's still to come, and an archive's for files without one.
    for time in [0, u32::MAX, 0x2a42_5e19, (NOW + 90 * DAY) as u32] {
        assert_eq!(made(&object(time), &[at(THEN), at(0)], at(NOW)).0, file, "{time:x}");
    }
    assert!(made(b"no program", &[at(0)], at(NOW)).0.is_none());
}

#[test]
fn only_what_came_out_later_is_ruled_out() {
    let year = Made::stated("1998").expect("a year");
    let day = Made::stated("1998-06-17").expect("a day");
    assert!(year.allows("1998-12-01") && year.allows("1997") && !year.allows("1999-01-01"));
    assert!(day.allows("1998-06") && day.allows("1998-06-17") && !day.allows("1998-06-18"));
    assert!(Made::stated("June 1998").is_err() && Made::stated("1998-13").is_err());
}

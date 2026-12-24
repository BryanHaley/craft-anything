//! The C interface. It takes pointers, so this module allows `unsafe`; all it does with them is
//! read two strings, write one and call back.
#![allow(unsafe_code)]

use craft_anything_decompile::{first, split::Split};
use std::ffi::{CStr, c_char, c_void};
use std::path::Path;
use std::time::Duration;

const OK: i32 = 0;
const BAD_ARGUMENT: i32 = 1;
const FAILED: i32 = 2;

type Progress = Option<unsafe extern "C" fn(exact: usize, open: usize, compiled: usize, user: *mut c_void) -> i32>;

#[unsafe(no_mangle)]
pub extern "C" fn craft_decompile_report_version() -> u32 {
    first::REPORT_VERSION
}

/// # Safety
/// `split` and `out` are null or strings ended by a zero, `message` is null or has room for
/// `message_size` bytes, and `progress` can be called with `user` until this returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn craft_decompile_first_pass(
    split: *const c_char,
    out: *const c_char,
    seconds: u32,
    progress: Progress,
    user: *mut c_void,
    message: *mut c_char,
    message_size: usize,
) -> i32 {
    let text = |p: *const c_char| {
        if p.is_null() {
            return None;
        }
        // SAFETY: not null, and the caller gives a string ended by a zero.
        unsafe { CStr::from_ptr(p) }.to_str().ok()
    };
    let tell = |exact: usize, open: usize, compiled: usize| match progress {
        // SAFETY: the caller's function, called on the caller's thread with the caller's pointer.
        Some(f) => unsafe { f(exact, open, compiled, user) != 0 },
        None => true,
    };
    let (code, why) = match (text(split), text(out)) {
        (Some(split), Some(out)) => {
            // A panic can't cross into the caller.
            let run = std::panic::AssertUnwindSafe(|| {
                let mut s = Split::open(Path::new(split))?;
                first::first_pass(&mut s, &[], Path::new(out), Duration::from_secs(u64::from(seconds)), false, &tell).map(|_| ())
            });
            match std::panic::catch_unwind(run) {
                Ok(Ok(())) => (OK, String::new()),
                Ok(Err(e)) => (FAILED, e),
                Err(_) => (FAILED, "the decompiler stopped unexpectedly".to_string()),
            }
        }
        _ => (BAD_ARGUMENT, "split and out must be UTF-8 paths".to_string()),
    };
    if !message.is_null() && message_size > 0 {
        let mut n = why.len().min(message_size - 1);
        while !why.is_char_boundary(n) {
            n -= 1;
        }
        // SAFETY: `message` has room for `message_size` bytes, and n + 1 is no more than that.
        unsafe {
            std::ptr::copy_nonoverlapping(why.as_ptr().cast::<c_char>(), message, n);
            message.add(n).write(0);
        }
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What can't be done is said in the room given, whole characters only, and never past it.
    #[test]
    fn a_failure_is_told_within_the_room_there_is() {
        let folder = c"no-such-folder-\u{e9}\u{e9}\u{e9}";
        for size in [1usize, 5, 17, 18, 400] {
            let mut room = vec![0x55 as c_char; size + 1];
            // SAFETY: the strings end in a zero and `room` has more than `size` bytes.
            let code = unsafe { craft_decompile_first_pass(folder.as_ptr(), c"out".as_ptr(), 0, None, std::ptr::null_mut(), room.as_mut_ptr(), size) };
            assert_eq!(code, FAILED);
            assert_eq!(room[size], 0x55, "nothing past the room given");
            // SAFETY: a zero was written within `size`.
            assert!(unsafe { CStr::from_ptr(room.as_ptr()) }.to_str().is_ok(), "whole characters");
        }
        // SAFETY: null pointers are allowed.
        assert_eq!(
            unsafe { craft_decompile_first_pass(std::ptr::null(), std::ptr::null(), 0, None, std::ptr::null_mut(), std::ptr::null_mut(), 0) },
            BAD_ARGUMENT
        );
    }
}

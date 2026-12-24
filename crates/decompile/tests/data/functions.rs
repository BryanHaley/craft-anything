//! Small functions for checking that P-code does what the processor does.
#![no_std]
#[panic_handler]
fn p(_: &core::panic::PanicInfo) -> ! { loop {} }

#[no_mangle]
pub extern "C" fn gcd(mut a: u32, mut b: u32) -> u32 {
    while a != b {
        if a < b { b -= a } else { a -= b }
    }
    a
}
#[no_mangle]
pub extern "C" fn bits(mut v: u32) -> u32 {
    let mut n = 0;
    while v != 0 { n += v & 1; v >>= 1; }
    n
}
#[no_mangle]
pub unsafe extern "C" fn checksum(p: *const u8, n: u32) -> u32 {
    let mut c = !0u32;
    for i in 0..n as usize {
        let b = unsafe { p.add(i).read_volatile() } as u32;
        c = if b & 1 != 0 { c.wrapping_mul(33) ^ b } else { (c >> 5).wrapping_sub(b << 3) };
    }
    !c
}
#[no_mangle]
pub unsafe extern "C" fn length(p: *const u8) -> u32 {
    let mut n = 0;
    while unsafe { p.add(n).read_volatile() } != 0 { n += 1; }
    n as u32
}
#[no_mangle]
pub unsafe extern "C" fn order(p: *mut i32, n: u32) {
    let n = n as usize;
    let mut i = 1;
    while i < n {
        let v = unsafe { *p.add(i) };
        let mut j = i;
        while j > 0 && unsafe { *p.add(j - 1) } > v {
            unsafe { *p.add(j) = *p.add(j - 1) };
            j -= 1;
        }
        unsafe { *p.add(j) = v };
        i += 1;
    }
}
#[no_mangle]
pub extern "C" fn limit(a: i32, b: i32) -> i32 {
    let s = a.wrapping_add(b);
    if a > 0 && b > 0 && s < 0 { i32::MAX } else if a < 0 && b < 0 && s >= 0 { i32::MIN } else { s }
}
#[no_mangle]
pub extern "C" fn tenth(v: i32) -> i32 { v / 10 }
#[no_mangle]
pub extern "C" fn mix(a: u32, b: u32) -> u32 {
    let x = a.rotate_left(b & 31) ^ (b >> 3);
    (x as u16 as u32).wrapping_mul(0x101) ^ (a as i8 as i32 as u32)
}
#[no_mangle]
pub extern "C" fn root(v: u32) -> u32 {
    let (mut r, mut bit, mut v) = (0u32, 1u32 << 30, v);
    while bit > v { bit >>= 2; }
    while bit != 0 {
        if v >= r + bit { v -= r + bit; r = (r >> 1) + bit; } else { r >>= 1; }
        bit >>= 2;
    }
    r
}
#[no_mangle]
pub unsafe extern "C" fn join(p: *mut u16, q: *const u16, n: u32) -> u32 {
    let mut t = 0u32;
    for i in 0..n as usize {
        let v = unsafe { *p.add(i) }.wrapping_add(unsafe { *q.add(i) });
        unsafe { *p.add(i) = v };
        t = t.wrapping_add(v as u32);
    }
    t
}

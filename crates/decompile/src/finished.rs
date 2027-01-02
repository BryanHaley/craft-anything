//! A finished program, of any processor, read for decompiling: its own functions, with what is
//! known of a library known as it is from outside.

use crate::any::{lifter, mode};
use crate::brought::Brought;
use crate::laid::Laid;
use crate::linked;

/// The program's own functions; those with names, in the file or by `library`, are what it calls.
pub fn read(bytes: &[u8], library: &[Brought]) -> Result<Laid, String> {
    let file = linked::read(bytes, true)?.with(library);
    let l = lifter(mode(&file.laid)).ok_or("no processor definition")?;
    let mut found = file.functions(&l);
    // Those with names are its compiler's library, which is known by them as it is from outside.
    let (theirs, own): (Vec<_>, Vec<_>) = found.functions.drain(..).partition(|f| !f.name.is_empty());
    found.functions = own;
    let known: Vec<(u32, String)> = theirs.into_iter().map(|f| (f.at, f.name)).collect();
    // ARM code comes to Thumb code by way of `ldr ip, [pc, #4]; add ip, ip, pc; bx ip`.
    let over = |a: u32| {
        let w = |k: u32| found.image.u32(a + k);
        (w(0) == Some(0xe59f_c004) && w(4) == Some(0xe08c_c00f) && w(8) == Some(0xe12f_ff1c)).then(|| w(12))?.map(|d| a.wrapping_add(12).wrapping_add(d) & !1)
    };
    let name = |a: u32| known.iter().find(|k| k.0 == a).map(|k| k.1.clone());
    let by_way: Vec<(u32, String)> = found.functions.iter().filter_map(|f| Some((f.at, name(over(f.at)?)?))).collect();
    let inside = |a: u32| library.iter().any(|b| a >= b.at && a < b.at + b.size);
    found.functions.retain(|f| !by_way.iter().any(|b| b.0 == f.at) && !inside(f.at));
    found.missing.extend(known.iter().cloned().chain(by_way));
    for f in found.functions.iter_mut().filter(|f| f.name.is_empty()) {
        f.name = format!("at_{:08x}", f.at);
    }
    Ok(found)
}

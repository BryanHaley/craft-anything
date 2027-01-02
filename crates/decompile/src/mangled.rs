//! What Visual C++'s names say of a function: its convention, how much it takes, and what it gives.

use crate::shape::{Convention, Gives, Proto};
use crate::tree::Ty;

/// What a function outside is known to take from its name in an object file; none when the name
/// doesn't say.
pub fn proto(name: &str) -> Option<Proto> {
    let base = Proto { returns: true, ..Proto::default() };
    if name.starts_with('?') {
        return signature(name).map(|s| Proto { name: Some(name.to_string()), ..s });
    }
    // `@Name@n`: the first two in registers; `_Name@n`: the callee takes them off the stack.
    let sized = |n: &str| n.rsplit_once('@').and_then(|(_, n)| n.parse::<u32>().ok());
    if let Some(n) = name.strip_prefix('@').and_then(sized) {
        let stack = (n / 4).saturating_sub(2);
        return Some(Proto { convention: Convention::Fast, ecx: n >= 4, edx: n >= 8, stack, pops: 4 * stack, ..base });
    }
    if let Some(n) = name.strip_prefix('_').and_then(sized) {
        return Some(Proto { convention: Convention::Stdcall, stack: n / 4, pops: n, ..base });
    }
    name.starts_with('_').then_some(Proto { open: true, ..base })
}

/// How a type is passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Passed {
    Nothing,
    Int(u32),
    Float(u32),
    /// By value, of a size its name doesn't say.
    Object,
    /// An address, and whether it's of characters.
    Address(bool),
}

impl Passed {
    fn plain(self) -> Self {
        if matches!(self, Self::Address(_)) { Self::Int(4) } else { self }
    }
}

/// Which of a function's arguments, the object left out, are addresses by its name, and of those
/// which are of characters.
pub fn addresses(name: &str) -> Option<Vec<Option<bool>>> {
    let (.., list, _) = parts(name)?;
    Some(list.into_iter().filter(|p| *p != Passed::Nothing).map(|p| if let Passed::Address(text) = p { Some(text) } else { None }).collect())
}

/// What a function of a 64-bit program takes and gives by its name: the object it's called on first,
/// and then where to put an object it gives back. None where the name doesn't say how that's done.
/// Last, whether it takes any number more.
pub fn wide(name: &str) -> Option<(Vec<Ty>, Ty, bool)> {
    // What makes an object with a virtual base is told whether to make that too, and no name says so.
    if !name.starts_with('?') || name.starts_with("??0") {
        return None;
    }
    let (member, _, gives, list, more) = parts(name)?;
    let as_type = |p: Passed| match p {
        Passed::Nothing => Ty::Void,
        Passed::Int(n) => Ty::Int(n, true),
        Passed::Float(n) => Ty::Float(n),
        // One that doesn't fit in a register is passed by where it is.
        Passed::Object | Passed::Address(_) => Ty::Int(8, true),
    };
    // A plain function gives a small one back in a register, and its name doesn't say how large it is.
    if gives == Passed::Object && !member {
        return None;
    }
    let first = usize::from(member) + usize::from(gives == Passed::Object);
    let mut all = vec![Ty::Int(8, true); first];
    all.extend(list.into_iter().filter(|p| *p != Passed::Nothing).map(as_type));
    // What takes one apart and frees it gives back where that was.
    let makes = name.starts_with("??_G") || name.starts_with("??_E");
    Some((all, if makes { Ty::Int(8, true) } else { as_type(gives) }, more))
}

struct Reader<'a> {
    text: &'a [u8],
    at: usize,
    /// Types a digit can stand for.
    types: Vec<Passed>,
}

/// Whether it's a member, its convention, what it gives and takes, and whether it takes any number
/// more.
fn parts(name: &str) -> Option<(bool, Convention, Passed, Vec<Passed>, bool)> {
    let mut r = Reader { text: name.as_bytes(), at: 1, types: Vec::new() };
    let bare = r.name()?;
    let (member, code) = match r.next()? {
        b'Y' | b'Z' => (false, 0),
        c @ b'A'..=b'X' => (!matches!((c - b'A') % 8, 2 | 3), (c - b'A') % 8),
        _ => return None,
    };
    // One that only moves `this`, and says by how much.
    if matches!(code, 6 | 7) {
        return None;
    }
    if member {
        r.qualifiers()?;
    }
    let convention = match r.next()? {
        b'A' | b'B' => Convention::Cdecl,
        b'E' | b'F' => Convention::This,
        b'G' | b'H' => Convention::Stdcall,
        b'I' | b'J' => Convention::Fast,
        _ => return None,
    };
    let gives = if r.eat(b'@') {
        // A constructor hands back the object, and the piece that destroys one and frees it does too.
        if bare { Passed::Int(4) } else { Passed::Nothing }
    } else {
        r.passed()?
    };
    let (list, varargs) = r.arguments()?;
    Some((member, convention, gives, list, varargs))
}

fn signature(name: &str) -> Option<Proto> {
    let (member, convention, gives, list, varargs) = parts(name)?;
    let gives = gives.plain();
    let list: Vec<Passed> = list.into_iter().map(Passed::plain).collect();
    let mut words = 0;
    let (mut ecx, mut edx) = (convention == Convention::This, false);
    if gives == Passed::Object {
        // One small enough comes in registers, and nothing says so.
        return None;
    }
    if member && convention != Convention::This {
        words += 1;
    }
    for a in &list {
        let n = match a {
            Passed::Nothing => continue,
            Passed::Int(n) | Passed::Float(n) => n.div_ceil(4),
            Passed::Object | Passed::Address(_) => return None,
        };
        if convention == Convention::Fast && n == 1 && matches!(a, Passed::Int(_)) && !edx {
            if ecx {
                edx = true
            } else {
                ecx = true
            }
            continue;
        }
        words += n;
    }
    let own = !varargs && convention != Convention::Cdecl;
    Some(Proto {
        convention: if varargs { Convention::Cdecl } else { convention },
        ecx,
        edx,
        stack: words,
        pops: if own { 4 * words } else { 0 },
        gives: match gives {
            Passed::Float(_) => Gives::Float,
            Passed::Int(8) => Gives::Long,
            Passed::Int(n) => Gives::Int(n),
            _ => Gives::Nothing,
        },
        varargs,
        returns: true,
        ..Proto::default()
    })
}

impl Reader<'_> {
    fn peek(&self) -> Option<u8> {
        self.text.get(self.at).copied()
    }

    fn next(&mut self) -> Option<u8> {
        self.at += 1;
        self.text.get(self.at - 1).copied()
    }

    fn eat(&mut self, c: u8) -> bool {
        let yes = self.peek() == Some(c);
        self.at += usize::from(yes);
        yes
    }

    /// Past a name and what it's in; whether it's a constructor's or the like.
    fn name(&mut self) -> Option<bool> {
        let mut makes = false;
        if self.peek() == Some(b'?') && self.text.get(self.at + 1) != Some(&b'$') {
            self.at += 1;
            let c = self.next()?;
            makes = c == b'0';
            if c == b'_' {
                makes = matches!(self.next()?, b'G' | b'E');
            }
        }
        self.scopes()?;
        Some(makes)
    }

    fn scopes(&mut self) -> Option<()> {
        while !self.eat(b'@') {
            self.piece()?;
        }
        Some(())
    }

    fn piece(&mut self) -> Option<()> {
        match self.next()? {
            b'0'..=b'9' => Some(()),
            b'?' => match self.next()? {
                b'$' => {
                    // A template: its name, then what it's given, with types counted afresh.
                    let kept = std::mem::take(&mut self.types);
                    if self.eat(b'?') {
                        _ = self.next()?
                    } else {
                        self.word()?
                    }
                    while !self.eat(b'@') {
                        self.given()?;
                    }
                    self.types = kept;
                    Some(())
                }
                b'A' => self.word(),
                // Inside a function: which of its scopes, and the function's whole name.
                _ => None,
            },
            _ => self.word(),
        }
    }

    fn word(&mut self) -> Option<()> {
        while self.next()? != b'@' {}
        Some(())
    }

    fn given(&mut self) -> Option<()> {
        if self.peek() == Some(b'$') && self.text.get(self.at + 1) != Some(&b'$') {
            self.at += 1;
            return match self.next()? {
                b'0' => self.number(),
                _ => None,
            };
        }
        if self.text.get(self.at..self.at + 3) == Some(b"$$V") {
            self.at += 3;
            return Some(());
        }
        self.passed().map(|_| ())
    }

    fn number(&mut self) -> Option<()> {
        self.eat(b'?');
        if self.next()?.is_ascii_digit() {
            return Some(());
        }
        self.word()
    }

    /// `const`, `volatile` and the like.
    fn qualifiers(&mut self) -> Option<()> {
        while matches!(self.peek()?, b'E' | b'F' | b'I') {
            self.at += 1;
        }
        matches!(self.next()?, b'A'..=b'D').then_some(())
    }

    fn arguments(&mut self) -> Option<(Vec<Passed>, bool)> {
        let mut out = Vec::new();
        if self.eat(b'X') {
            return Some((out, false));
        }
        loop {
            match self.peek()? {
                b'@' => {
                    self.at += 1;
                    return Some((out, false));
                }
                b'Z' => {
                    self.at += 1;
                    return Some((out, true));
                }
                c @ b'0'..=b'9' => {
                    self.at += 1;
                    out.push(*self.types.get(usize::from(c - b'0'))?);
                }
                _ => {
                    let from = self.at;
                    let t = self.passed()?;
                    if self.at - from > 1 && self.types.len() < 10 {
                        self.types.push(t);
                    }
                    out.push(t);
                }
            }
        }
    }

    fn passed(&mut self) -> Option<Passed> {
        Some(match self.next()? {
            b'X' => Passed::Nothing,
            b'C' | b'D' | b'E' => Passed::Int(1),
            b'F' | b'G' => Passed::Int(2),
            b'H' | b'I' | b'J' | b'K' => Passed::Int(4),
            b'M' => Passed::Float(4),
            b'N' | b'O' => Passed::Float(8),
            b'_' => match self.next()? {
                b'J' | b'K' => Passed::Int(8),
                b'N' | b'D' | b'E' | b'Q' => Passed::Int(1),
                b'W' | b'S' | b'F' | b'G' => Passed::Int(2),
                b'U' | b'H' | b'I' => Passed::Int(4),
                _ => return None,
            },
            b'P' | b'Q' | b'R' | b'S' | b'A' | b'B' => self.pointer()?,
            b'T' | b'U' | b'V' => {
                self.scopes()?;
                Passed::Object
            }
            b'W' => {
                self.next()?;
                self.scopes()?;
                Passed::Int(4)
            }
            // A result's own qualifiers.
            b'?' => {
                self.qualifiers()?;
                self.passed()?
            }
            b'$' if self.eat(b'$') => match self.next()? {
                b'Q' | b'R' => self.pointer()?,
                b'T' => Passed::Address(false),
                b'C' => {
                    self.qualifiers()?;
                    self.passed()?
                }
                _ => return None,
            },
            _ => return None,
        })
    }

    fn pointer(&mut self) -> Option<Passed> {
        if self.eat(b'6') {
            self.next()?;
            if !self.eat(b'@') {
                self.passed()?;
            }
            self.arguments()?;
            self.next()?;
            return Some(Passed::Address(false));
        }
        self.qualifiers()?;
        if self.eat(b'Y') {
            let n = self.next()?.checked_sub(b'/')?;
            for _ in 0..n.min(10) {
                self.number()?;
            }
        }
        let text = matches!(self.peek()?, b'C' | b'D' | b'E');
        self.passed()?;
        Some(Passed::Address(text))
    }
}

/// A name as Visual C++ would spell its function and class, whichever way its compiler spells them:
/// `Draw__4FireFi` and `_ZN4Fire4DrawEi` are both `?Draw@Fire@@` with what they take after that. None
/// for one that is spelled so already, or that is C's.
pub fn neutral(name: &str) -> Option<String> {
    if name.starts_with('?') {
        return None;
    }
    name.strip_prefix("_Z").map_or_else(|| older(name), itanium)
}

/// Names with how long each is in front of it, one after another: `5Outer5Inner`.
struct Lengths<'a>(&'a str);

impl<'a> Lengths<'a> {
    fn next(&mut self) -> Option<&'a str> {
        let digits = self.0.bytes().take_while(u8::is_ascii_digit).count();
        let n: usize = self.0.get(..digits)?.parse().ok()?;
        let own = self.0.get(digits..digits + n).filter(|_| n > 0)?;
        self.0 = &self.0[digits + n..];
        Some(own)
    }
}

/// What kind of member a name is of a class.
fn spelled(own: &str, classes: &[&str], rest: &str) -> String {
    let inside: String = classes.iter().rev().map(|c| format!("{c}@")).collect();
    format!("{own}@{inside}@{rest}")
}

fn itanium(name: &str) -> Option<String> {
    let (table, name) = name.strip_prefix("TV").map_or((false, name), |n| (true, n));
    let nested = name.strip_prefix('N');
    let mut rest = Lengths(nested.unwrap_or(name).trim_start_matches(['K', 'V', 'L']));
    let mut all = Vec::new();
    while let Some(n) = rest.next() {
        all.push(n);
        if nested.is_none() {
            break;
        }
        rest.0 = rest.0.trim_start_matches('L');
    }
    let after = rest.0;
    if table {
        return (!all.is_empty()).then(|| format!("??_7{}6B@", spelled("", &all, "").trim_start_matches('@')));
    }
    let free = |w: &str| after.starts_with(w) && all.is_empty();
    if free("nw") || free("dl") {
        return Some(format!("{}{after}", if free("nw") { "??2@Y" } else { "??3@Y" }));
    }
    let end = |kinds: &[&str]| kinds.iter().find_map(|k| after.strip_prefix(k));
    if let Some(r) = end(&["C1E", "C2E", "C3E"]) {
        return Some(format!("??0{}", spelled("", &all, r).trim_start_matches('@')));
    }
    if let Some(r) = end(&["D0E", "D1E", "D2E"]) {
        return Some(format!("??1{}", spelled("", &all, r).trim_start_matches('@')));
    }
    let own = all.pop()?;
    Some(format!("?{}", spelled(own, &all, after.strip_prefix('E').unwrap_or(after))))
}

/// As the first C++ compiler did, and ARM's, CodeWarrior and old GCCs after it.
fn older(name: &str) -> Option<String> {
    let from = name.find(|c| c != '_')?;
    let cut = name[from..].match_indices("__").map(|m| m.0 + from).find(|k| name[k + 2..].starts_with(|c: char| c.is_ascii_digit() || "FQ".contains(c)))?;
    let (own, rest) = (&name[..cut], &name[cut + 2..]);
    let mut classes = Vec::new();
    let mut after = Lengths(rest);
    if let Some(r) = rest.strip_prefix('Q') {
        let n = r.chars().next()?.to_digit(10)?;
        after = Lengths(r[1..].trim_start_matches('_'));
        for _ in 0..n {
            classes.push(after.next()?);
        }
    } else if !rest.starts_with('F') {
        classes.push(after.next()?);
    }
    let after = after.0;
    // A plain function's name may have two of them in it, with a number after.
    if classes.is_empty() && !after.starts_with('F') || !(after.is_empty() || after.starts_with(['F', 'C', 'S', 'V', '_'])) {
        return None;
    }
    let class = || spelled("", &classes, after).trim_start_matches('@').to_string();
    Some(match own {
        "__ct" => format!("??0{}", class()),
        "__dt" => format!("??1{}", class()),
        "__VTABLE" => format!("??_7{}6B@", spelled("", &classes, "").trim_start_matches('@')),
        "__nw" => format!("??2@Y{after}"),
        "__dl" => format!("??3@Y{after}"),
        _ => format!("?{}", spelled(own, &classes, after)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_tells_how_a_function_is_called() {
        let p = |n: &str| proto(n).map(|p| (p.convention, p.stack, p.pops, p.gives));
        assert_eq!(p("?Set@Thing@@QAEXHPAV1@N@Z"), Some((Convention::This, 4, 16, Gives::Nothing)));
        assert_eq!(p("?f@@YAMPBDZZ"), Some((Convention::Cdecl, 1, 0, Gives::Float)), "any number of arguments");
        assert_eq!(p("??0A@@QAE@ABV0@@Z"), Some((Convention::This, 1, 4, Gives::Int(4))));
        assert_eq!(p("?each@@YAXPAHP6AXH@Z1@Z"), Some((Convention::Cdecl, 3, 0, Gives::Nothing)), "a digit for a type that came before");
        assert_eq!(p("?g@@YAXV?$P@H@@@Z"), None, "a structure of a size nobody says");
        assert_eq!(addresses("?Set@Thing@@QAEXPBDHPAV1@@Z"), Some(vec![Some(true), None, Some(false)]));
        let w = wide("?putback@?$basic_istream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@D@Z").unwrap();
        assert_eq!(w, (vec![Ty::Int(8, true), Ty::Int(1, true)], Ty::Int(8, true), false));
        let w = wide("?rdstr@A@@QEBA?AVB@@N@Z").unwrap();
        assert_eq!(w.0, [Ty::Int(8, true), Ty::Int(8, true), Ty::Float(8)], "where to put an object it gives back");
        assert_eq!(p("@h@12"), Some((Convention::Fast, 1, 4, Gives::Nothing)));
        assert_eq!(p("_w@8"), Some((Convention::Stdcall, 2, 8, Gives::Nothing)));
    }
}

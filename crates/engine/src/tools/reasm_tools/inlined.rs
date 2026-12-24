//! What Visual C++'s optimiser made of a function that its source doesn't show: the library
//! functions it wrote out in place (strlen, strcpy, memset and the like), and the arguments it
//! passes a `static` function in registers of its own choice. Read from a function's instructions
//! as the split writes them, and as seen from Visual C++ .NET 2002 on sources of ours.

use std::collections::BTreeMap;

/// An instruction and the line it is on: its operation, without size or encoding, and operands.
struct Insn {
    line: usize,
    op: String,
    args: Vec<String>,
}

fn insns(asm: &str) -> Vec<Insn> {
    let mut out = Vec::new();
    for (line, text) in asm.lines().enumerate() {
        let Some((_, code)) = text.trim_start().strip_prefix("/*").and_then(|r| r.split_once("*/")) else { continue };
        let code = code.trim();
        // An encoding the assembler wouldn't choose is written as its bytes, with what it is after.
        let code = match code.strip_prefix(".byte").and_then(|r| r.split_once("/*")) {
            Some((_, said)) => said.trim_end().trim_end_matches("*/").trim(),
            None => code.split("/*").next().unwrap_or_default().trim(),
        };
        let code = if code.starts_with('{') { code.split_once('}').map_or(code, |(_, r)| r.trim()) } else { code };
        if code.is_empty() || code.starts_with('.') {
            continue;
        }
        let (mut op, mut rest) = code.split_once(char::is_whitespace).unwrap_or((code, ""));
        let mut whole = op.trim_end_matches(".s").to_string();
        if op.starts_with("rep") {
            (op, rest) = rest.trim().split_once(char::is_whitespace).unwrap_or((rest, ""));
            whole = format!("{whole} {op}");
        }
        out.push(Insn { line, op: whole, args: super::hybrid::operands(rest.trim()) });
    }
    out
}

/// The register an operand is, whole or in part, by its 32-bit name.
fn register(operand: &str) -> Option<&'static str> {
    Some(match operand.strip_prefix('%')? {
        "eax" | "ax" | "al" | "ah" => "eax",
        "ebx" | "bx" | "bl" | "bh" => "ebx",
        "ecx" | "cx" | "cl" | "ch" => "ecx",
        "edx" | "dx" | "dl" | "dh" => "edx",
        "esi" | "si" => "esi",
        "edi" | "di" => "edi",
        _ => return None,
    })
}

/// The registers besides ecx and edx that a 32-bit x86 function reads before anything sets them:
/// no calling convention passes an argument there, so its compiler chose them, as it does for a
/// `static` function whose every caller it sees.
pub(super) fn chosen_registers(asm: &str) -> Vec<&'static str> {
    if !asm.contains(".code32") {
        return Vec::new();
    }
    let all = insns(asm);
    let mut out = Vec::new();
    for r in ["eax", "ebx", "esi", "edi"] {
        for i in &all {
            // A call's result, or what it leaves of it, is in eax.
            if r == "eax" && (i.op.starts_with("call") || i.op.starts_with("jmp") || i.op.starts_with("ret")) {
                break;
            }
            let is = |a: &String| register(a) == Some(r);
            let same = i.args.len() == 2 && i.args[0] == i.args[1];
            let padding = i.op.starts_with("mov") && same
                || i.op.starts_with("lea")
                    && i.args.first().is_some_and(|a| a.starts_with(&format!("(%{r})")) || a.starts_with("0("))
                    && i.args.last().is_some_and(is);
            // Saved, most often: one pushed as an argument is read elsewhere too or not counted.
            if padding || i.op.starts_with("push") {
                continue;
            }
            let through = |a: &String| a.contains('(') && a.contains(&format!("%{r}"));
            let written = i.args.last().is_some_and(is);
            let pure = ["mov", "lea", "pop", "set", "fnstsw", "fstsw"].iter().any(|w| i.op.starts_with(w)) || i.op.starts_with("imul") && i.args.len() == 3;
            let zeroing = (i.op.starts_with("xor") || i.op.starts_with("sub")) && same;
            let sources = i.args.len().saturating_sub(1);
            let read = i.args.iter().any(through) || (!zeroing && i.args.iter().take(sources).any(is)) || (written && !pure && !zeroing);
            if read {
                out.push(r);
            }
            if read || written {
                break;
            }
        }
    }
    out
}

/// The library functions Visual C++ wrote out in a function's instructions, by the line each is
/// said on.
pub(super) fn library_calls(asm: &str) -> BTreeMap<usize, String> {
    let all = insns(asm);
    let mut out = BTreeMap::new();
    let memory = |a: &str| a.strip_prefix("(%").and_then(|r| r.strip_suffix(')')).map(str::to_string);
    let set_before = |at: usize, r: &str| {
        all[..at].iter().rev().take(12).find(|i| i.args.last().is_some_and(|a| a.strip_prefix('%') == Some(r))).map(|i| (i.op.as_str(), i.args.as_slice()))
    };
    for (n, i) in all.iter().enumerate() {
        let next = |k: usize| all.get(n + k);
        let is = |k: usize, op: &str| next(k).is_some_and(|x| x.op.starts_with(op));
        // One byte at a time until a zero: `mov (%a),%b` first.
        let from = i.args.first().and_then(|a| memory(a)).filter(|_| i.op.starts_with("mov") && i.args.len() == 2);
        if let Some(a) = from {
            let b = &i.args[1];
            let on = |k: usize| next(k).is_some_and(|x| x.op.starts_with("inc") && x.args.first().is_some_and(|r| r.strip_prefix('%') == Some(a.as_str())));
            let ends = |k: usize| is(k, "test") && next(k).is_some_and(|x| x.args.iter().all(|r| r == b)) && is(k + 1, "jne");
            let stored = |k: usize| next(k).is_some_and(|x| x.op.starts_with("mov") && x.args.len() == 2 && x.args[0] == *b && x.args[1].starts_with('('));
            if on(1) && ends(2) {
                let past = set_before(n, &a).is_some()
                    && all[..n].iter().rev().take(4).any(|x| x.op.starts_with("lea") && x.args.first() == Some(&format!("1(%{a})")));
                let measured = (4..8).any(|k| is(k, "sub") && next(k).is_some_and(|x| x.args.last().is_some_and(|r| r.strip_prefix('%') == Some(a.as_str()))));
                if past && measured {
                    out.insert(i.line, format!("this loop, to the sub after it, is strlen of what %{a} points to here"));
                }
            } else if stored(1) && on(2) && ends(3) {
                out.insert(i.line, format!("this loop is strcpy from what %{a} points to here"));
            }
        }
        let count = || {
            set_before(n, "ecx").and_then(|(op, args)| {
                let v = args.first()?.strip_prefix('$')?;
                let v = v.strip_prefix("0x").map_or_else(|| v.parse().ok(), |h| u64::from_str_radix(h, 16).ok())?;
                op.starts_with("mov").then_some(v * 4)
            })
        };
        let whole =
            i.args.iter().any(|a| a == "%eax") || i.op.ends_with("movsl") || i.op.ends_with("movsd") || i.op.ends_with("stosl") || i.op.ends_with("stosd");
        if i.op.starts_with("rep stos") && whole {
            let zero = set_before(n, "eax").is_some_and(|(op, args)| op.starts_with("xor") && args.len() == 2 && args[0] == args[1]);
            if let (Some(bytes), true) = (count(), zero) {
                out.insert(i.line, format!("memset(…, 0, {bytes:#x}) of what %edi points to"));
            }
        } else if i.op.starts_with("rep movs")
            && whole
            && let Some(bytes) = count()
        {
            out.insert(i.line, format!("a copy of {bytes:#x} bytes from %esi to %edi: a structure assigned, or memcpy"));
        }
        let minus = |x: &Insn| x.args.first().is_some_and(|a| a == "$0xffffffff" || a == "$-1");
        if i.op.starts_with("sbb") && i.args.len() == 2 && i.args[0] == i.args[1] && (1..4).any(|k| is(k, "sbb") && next(k).is_some_and(minus)) {
            out.insert(i.line, "with the loop before it that compares two bytes at a time, this is strcmp".to_string());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asm(body: &str) -> String {
        format!("\t.code32\nf:\n{}", body.lines().map(|l| format!("/* 1000 */\t{}\n", l.trim())).collect::<String>())
    }

    /// FDNY's sub_10004ed0 takes its argument in %esi; what is saved, set first or only fills
    /// space isn't an argument.
    #[test]
    fn registers_the_compiler_chose_are_read_before_they_are_set() {
        let taken = asm("push %edi\npush $A_1\ncall L_2\nmov.s %esi,%eax\nmov.s %edi,%edi\nlea 4(%esp),%edi\nrep stos %eax,(%edi)\npop %edi\nret");
        assert_eq!(chosen_registers(&taken), ["esi"]);
        let usual = asm("push %esi\nmov 8(%esp),%esi\n{disp32} lea (%ebx),%ebx\n.byte 0x33, 0xc0 /* xor %eax,%eax */\nadd %esi,%eax\npop %esi\nret");
        assert!(chosen_registers(&usual).is_empty());
        assert_eq!(chosen_registers(&asm("inc %eax\nret")), ["eax"]);
        assert!(chosen_registers(&asm("call L_1\ntest %eax,%eax\nret")).is_empty(), "a call's result");
    }

    #[test]
    fn library_functions_written_out_are_named() {
        let code = asm("mov.s %esi,%eax\nlea 1(%eax),%edx\nmov (%eax),%cl\ninc %eax\ntest %cl,%cl\njne .L_1\n.byte 0x2b, 0xc2 /* sub %edx,%eax */\n\
             .byte 0x33, 0xc0 /* xor %eax,%eax */\nmov $0x5f,%ecx\nlea 0x10(%esp),%edi\nrep stos %eax,(%edi)\n\
             mov.s %esi,%eax\nsub %esi,%edx\nmov (%eax),%cl\nmov %cl,(%edx,%eax)\ninc %eax\ntest %cl,%cl\njne .L_2\nret");
        let said: Vec<String> = library_calls(&code).into_values().collect();
        assert!(said.len() == 3 && said[0].contains("strlen") && said[1].contains("memset(…, 0, 0x17c)") && said[2].contains("strcpy"), "{said:?}");
        assert!(library_calls(&asm("mov (%eax),%cl\ninc %eax\nadd %ecx,%edx\nret")).is_empty());
    }
}

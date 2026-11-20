//! What a review of the xv6 rebuild found that no behaviour check would: constants typed out as
//! long hex literals (three were a digit off), comments that say what "the original" does with no
//! evidence (one said the original never checks a result it does check), and code kept only to
//! silence warnings. A High accuracy build is held to these before it is done.

use std::path::Path;

/// A hex literal with this many digits or more (underscores aside) is a constant to name.
const LONG_HEX: usize = 9;
/// The most places named for each kind of problem.
const SHOWN: usize = 8;
/// The most source files and bytes looked at.
const MAX_FILES: usize = 2_000;
const MAX_BYTES: u64 = 2 << 20;
/// Source files, by extension.
const SOURCE: &[&str] = &["rs", "c", "h", "cc", "cpp", "hpp", "cs", "go", "java", "kt", "swift", "ts", "js", "py", "zig"];
/// Folders that hold build output or dependencies, not the build's own code.
const SKIP: &[&str] = &["target", "node_modules", "dist", "build", "out", "obj", "bin", ".git", "vendor", "accuracy"];

/// One kind of problem and where it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub title: &'static str,
    pub places: Vec<String>,
    pub fix: &'static str,
}

fn files(dir: &Path, out: &mut Vec<std::path::PathBuf>, depth: usize) {
    if depth > 12 || out.len() >= MAX_FILES {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    let mut entries: Vec<_> = entries.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let p = e.path();
        let name = e.file_name().to_string_lossy().into_owned();
        if p.is_dir() {
            if !SKIP.contains(&name.as_str()) && !name.starts_with('.') {
                files(&p, out, depth + 1);
            }
        } else if p.extension().and_then(|x| x.to_str()).is_some_and(|x| SOURCE.contains(&x)) && e.metadata().is_ok_and(|m| m.len() <= MAX_BYTES) {
            out.push(p);
        }
    }
}

/// The comment on a line, if any (`//`, `#` for Python, or a `/* … */` line).
fn comment(line: &str, python: bool) -> Option<&str> {
    let t = line.trim_start();
    if let Some(c) = t.strip_prefix("//").or_else(|| t.strip_prefix("/*")).or_else(|| t.strip_prefix('*')) {
        return Some(c);
    }
    if python && let Some(c) = t.strip_prefix('#') {
        return Some(c);
    }
    line.find("//").and_then(|i| line.get(i + 2..))
}

/// Long hex literals in a line's code (not its comment), digits counted without underscores.
fn long_hex(code: &str) -> Option<String> {
    let bytes = code.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        let start_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        if start_ok && bytes[i] == b'0' && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X') {
            let mut j = i + 2;
            let mut digits = 0;
            while j < bytes.len() && (bytes[j].is_ascii_hexdigit() || bytes[j] == b'_') {
                if bytes[j] != b'_' {
                    digits += 1;
                }
                j += 1;
            }
            if digits >= LONG_HEX {
                return code.get(i..j).map(str::to_string);
            }
            i = j;
        } else {
            i += 1;
        }
    }
    None
}

/// Whether a line defines a named constant (where a long literal belongs).
fn defines_constant(code: &str) -> bool {
    let t = code.trim_start();
    ["const ", "pub const ", "pub(crate) const ", "static ", "pub static ", "#define ", "enum ", "constexpr "].iter().any(|k| t.starts_with(k))
        || t.split_whitespace().next().is_some_and(|w| w.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_') && t.contains('='))
}

/// Whether a comment claims what the original does without evidence (an evidence id or address).
fn unproven_claim(c: &str) -> bool {
    let l = c.to_lowercase();
    let claims = [
        "the original never",
        "the original doesn't",
        "the original does not",
        "the original always",
        "the original ignores",
        "the original skips",
        "original never checks",
    ];
    claims.iter().any(|k| l.contains(k)) && !l.contains("ev_") && !l.contains("0x")
}

/// Code kept only to silence warnings.
fn keeper(code: &str) -> bool {
    let t = code.trim();
    t.starts_with("#[allow(dead_code)]")
        || t.starts_with("#![allow(dead_code)]")
        || ["fn _refs", "fn _keep", "fn keep_imports", "fn _unused", "fn _sizes"].iter().any(|k| t.contains(k))
}

/// The hygiene findings for the build's source under `app` (empty when clean).
pub fn scan(app: &Path) -> Vec<Finding> {
    let mut list = Vec::new();
    files(app, &mut list, 0);
    let (mut hex, mut claims, mut keepers) = (Vec::new(), Vec::new(), Vec::new());
    for f in &list {
        let Ok(text) = std::fs::read_to_string(f) else { continue };
        let rel = f.strip_prefix(app).unwrap_or(f).to_string_lossy().replace('\\', "/");
        let python = f.extension().is_some_and(|x| x == "py");
        for (n, line) in text.lines().enumerate() {
            let c = comment(line, python);
            let code = match line.find("//") {
                Some(i) if !python => line.get(..i).unwrap_or(line),
                _ => line,
            };
            let is_comment_line = c.is_some() && line.trim_start().starts_with(['/', '*', '#']);
            if !is_comment_line
                && !defines_constant(code)
                && let Some(lit) = long_hex(code)
            {
                hex.push(format!("{rel}:{} {lit}", n + 1));
            }
            if c.is_some_and(unproven_claim) {
                claims.push(format!("{rel}:{}", n + 1));
            }
            if !is_comment_line && keeper(code) {
                keepers.push(format!("{rel}:{}", n + 1));
            }
        }
    }
    let mut out = Vec::new();
    if !hex.is_empty() {
        out.push(Finding {
            title: "Long constants are named, not typed out",
            places: hex,
            fix: "give each long hex value a named constant built from the original's own definitions (TRAPFRAME + 1, not 0x3fffffe001), and check it against the original",
        });
    }
    if !claims.is_empty() {
        out.push(Finding {
            title: "Claims about what the original does carry their evidence",
            places: claims,
            fix: "check each claim against the original's code and cite the evidence id or address in the comment, or correct the code if the original does do it",
        });
    }
    if !keepers.is_empty() {
        out.push(Finding {
            title: "No code kept only to silence warnings",
            places: keepers,
            fix: "delete the dead code and the functions that only keep imports or items alive, and the debug probes with them",
        });
    }
    out
}

impl Finding {
    /// The places, cut to [`SHOWN`], for a note.
    pub fn shown(&self) -> String {
        let more = self.places.len().saturating_sub(SHOWN);
        let list = self.places.iter().take(SHOWN).cloned().collect::<Vec<_>>().join(", ");
        if more > 0 { format!("{list} and {more} more") } else { list }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The xv6 rebuild's own lines: a mistyped limit inline, a claim against the original with no
    /// evidence, a keeper function and an allow(dead_code); named constants and cited claims pass.
    #[test]
    fn typed_out_constants_unproven_claims_and_keepers_are_found() {
        let d = tempfile::tempdir().unwrap();
        let src = d.path().join("kernel").join("src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(d.path().join("kernel").join("target")).unwrap();
        std::fs::write(
            src.join("proc.rs"),
            "pub const TRAPFRAME: u64 = 0x3f_ffff_e000;\n\
             fn growproc(n: i64) -> i64 {\n    if newsz >= 0x3fff_fffe_0001 { return -1; }\n    if a == 0x8000_0000_0000_0005 {}\n    0\n}\n\
             // The original never checks fdalloc's result.\n\
             // The original never checks this (ev_2f21722a).\n\
             #[allow(dead_code)]\nfn _refs() {}\n\
             let small = 0x8000_1000;\n",
        )
        .unwrap();
        std::fs::write(d.path().join("kernel").join("target").join("gen.rs"), "let x = 0x123456789abc;\n").unwrap();
        let found = scan(d.path());
        let hex = found.iter().find(|f| f.title.starts_with("Long constants")).unwrap();
        assert_eq!(
            hex.places,
            ["kernel/src/proc.rs:3 0x3fff_fffe_0001", "kernel/src/proc.rs:4 0x8000_0000_0000_0005"],
            "the named constant and build output are left alone"
        );
        let claims = found.iter().find(|f| f.title.starts_with("Claims")).unwrap();
        assert_eq!(claims.places, ["kernel/src/proc.rs:7"], "a cited claim passes");
        let keepers = found.iter().find(|f| f.title.starts_with("No code kept")).unwrap();
        assert_eq!(keepers.places.len(), 2);
        // A clean tree has nothing to say.
        let clean = tempfile::tempdir().unwrap();
        std::fs::write(clean.path().join("main.rs"), "const LIMIT: u64 = TRAPFRAME + 1;\nfn main() {}\n").unwrap();
        assert!(scan(clean.path()).is_empty());
    }
}

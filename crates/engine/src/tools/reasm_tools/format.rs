//! `native_match_format`: a split's source laid out by the formatter its language has, in that
//! formatter's own standard style (LLVM's, for clang-format) without the parts of it that do more
//! than move space.
//!
//! The first time writes the style in the split's folder (`.clang-format`), and from then on the
//! source is laid out again before each commit, so a commit's changes are changes of the code. The
//! person can edit that file. A file whose words would come out otherwise is left as it was, but
//! the same words are not always the same instructions: a compiler can go by the line something is
//! on. So a build has to follow, and a function whose code did change is put back with the
//! formatter told to keep off it ([`leave`]).

use super::first_pass::FOLDER as DRAFTS;
use super::hybrid::{load_manifest, split_is_cpp};
use super::lookup::{self, Language};
use super::write;
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_evidence::{ErrorCode, ToolError};
use craft_anything_platform::process::{Cancel, Process};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const FORMAT_TOOL: &str = "native_match_format";
/// The style file, which is also what says a split's source is kept laid out.
pub const STYLE: &str = ".clang-format";
/// LLVM's own style, but for what puts lines in another order (a system's headers need theirs:
/// windows.h before those that use it), adds or takes out anything, or breaks up text
/// ([`same_code`]); and with longer lines, so fewer statements are broken over several.
const STYLE_TEXT: &str = "# The program's source is laid out with this before each commit.
# What is changed from LLVM's style keeps the formatter from doing more than moving space, so that
# the compiler makes the same instructions.
BasedOnStyle: LLVM
ColumnLimit: 120
SortIncludes: Never
IncludeBlocks: Preserve
SortUsingDeclarations: false
FixNamespaceComments: false
BreakStringLiterals: false
ReflowComments: false
";
/// What the formatter goes by, around source it leaves as it is.
const OFF: &str = "// clang-format off";
const ON: &str = "// clang-format on";
/// Files given to one run of the formatter.
const AT_ONCE: usize = 100;
const TIME: Duration = Duration::from_secs(300);

pub fn specs() -> Vec<ToolSpec> {
    vec![ToolSpec {
        id: FORMAT_TOOL,
        title: "Lay out the source",
        summary: "In instruction matching, lay out a split's source and headers with clang-format in LLVM's style, and keep it so: from then on it is done again before each commit. Do it once the names are real (native_match_rename). The style is in the split's .clang-format, which the person can edit. Only space moves, but a compiler can still make other instructions of a function in another layout: build after it (native_reasm_hybrid), and put `// clang-format off` and `// clang-format on` around one whose code changed, with its earlier layout. C and C++; other languages' files are left as they are and counted.",
        beginner: "Tidies how the code is laid out, without changing what it does.",
        toolset: Toolset::Native,
        effects: Effects::NATIVE_EVIDENCE.union(Effects::WRITES_FILESYSTEM),
        requires: Requires::Nothing,
        input_schema: schema_of::<FormatParams>,
        run: native_match_format,
    }]
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FormatParams {
    /// Absolute path of a split's folder.
    pub folder: String,
}

/// What a run came to.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Formatted {
    pub changed: usize,
    /// Files in a language there is no formatter for here.
    pub others: usize,
    /// Files the formatter would have changed the code of.
    pub left: Vec<String>,
}

/// Whether the split's source is kept laid out.
pub fn kept(folder: &Path) -> bool {
    folder.join(STYLE).is_file()
}

/// clang-format, from the toolchain the split is built with, else on the path.
fn formatter(folder: &Path) -> PathBuf {
    let name = if cfg!(windows) { "clang-format.exe" } else { "clang-format" };
    load_manifest(folder)
        .ok()
        .and_then(|m| [m.assembler.program, m.linker].iter().filter_map(|p| Some(Path::new(p).parent()?.join(name))).find(|p| p.is_file()))
        .unwrap_or_else(|| PathBuf::from(name))
}

/// `text` without its comments, each a space.
fn without_comments(text: &str, language: &Language) -> String {
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while let Some(c) = text[i..].chars().next() {
        let rest = &text[i..];
        if language.line_comments.iter().any(|m| rest.starts_with(m)) {
            i += rest.find('\n').unwrap_or(rest.len());
        } else if let Some((open, close)) = language.block_comments.iter().find(|(o, _)| rest.starts_with(o)) {
            out.push(' ');
            i += rest[open.len()..].find(close).map_or(rest.len(), |n| open.len() + n + close.len());
        } else if language.quotes.contains(&c) {
            let mut escaped = false;
            let end = rest[1..].char_indices().find(|(_, x)| {
                let ends = !escaped && (*x == c || *x == '\n');
                escaped = language.escapes && *x == '\\' && !escaped;
                ends
            });
            let len = end.map_or(rest.len(), |(n, x)| 1 + n + x.len_utf8());
            out.push_str(&rest[..len]);
            i += len;
        } else {
            out.push(c);
            i += c.len_utf8();
        }
    }
    out
}

/// `text` without its comments and the space that only lays it out: what two texts share when they are the same
/// code. Directives keep their lines, and quotes what is in them.
pub(super) fn squeezed(text: &str, language: &Language) -> String {
    let word = |c: char| c.is_alphanumeric() || c == '_';
    let text = without_comments(text, language);
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let (mut quote, mut gap, mut directive) = (None::<char>, false, false);
    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            out.push(c);
            if c == '\\' && language.escapes {
                out.extend(chars.next());
            } else if c == q {
                quote = None;
            }
            continue;
        }
        if c == '\n' && directive {
            directive = false;
            out.push('\n');
            continue;
        }
        if c.is_whitespace() {
            gap = true;
            continue;
        }
        // Two operators written apart (`a - -b`) aren't the one they'd make together.
        let last = out.chars().last();
        if gap && last.is_some_and(|l| (word(l) && word(c)) || (l == c && "+-&|<>=:".contains(c))) {
            out.push(' ');
        }
        gap = false;
        if Some(c) == language.directive && last.is_none_or(|l| l == '\n' || ";}".contains(l)) && !directive {
            directive = true;
            if last.is_some_and(|l| l != '\n') {
                out.push('\n');
            }
        }
        if language.quotes.contains(&c) {
            quote = Some(c);
        }
        out.push(c);
    }
    out
}

/// Whether two layouts are of the same code. Text broken in two is other code: a compiler that keeps
/// one copy of equal strings needn't know a joined one for the same (ADS 1.2 doesn't, and BioShock's
/// HackingGame::Render, whose hints are each there twice, came out otherwise for it).
fn same_code(a: &str, b: &str, language: &Language) -> bool {
    squeezed(a, language) == squeezed(b, language)
}

/// Whether the formatter is told to leave what is at `at` in `text`.
pub(super) fn left_alone(text: &str, at: usize) -> bool {
    let before = text.get(..at).unwrap_or(text);
    before.rfind(OFF).is_some_and(|off| before.rfind(ON).is_none_or(|on| on < off))
}

/// `source`, with the formatter told to leave it.
pub(super) fn guarded(source: &str) -> String {
    format!("{OFF}\n{}\n{ON}", source.trim_end())
}

/// Give functions the layout they had before (`was`), and have the formatter keep it: the compiler
/// made something else of them in the new one. Those whose definition was found.
pub fn leave(folder: &Path, was: &super::tidy::Snapshot, entries: &[u64]) -> Result<Vec<u64>, ToolError> {
    let Some(rec) = super::hybrid::load_record(folder)? else { return Ok(Vec::new()) };
    let mut done = Vec::new();
    for f in rec.functions.iter().filter(|f| f.from == "c" && entries.contains(&f.entry)) {
        let path = super::tidy::source_of(folder, f);
        let Some(old) = was.text_of(&path) else { continue };
        let now = std::fs::read_to_string(&path).map_err(|e| ToolError::io(path.display(), e))?;
        let own = |t: &str| super::tidy::definition(t, &f.symbol);
        let (Some(a), Some(b)) = (own(&old), own(&now)) else { continue };
        // A second time, what is around the function matters too, and a draft's file is all its own.
        let text = if left_alone(&now, b.start) {
            if !super::first_pass::is_draft(folder, &path) || now.starts_with(OFF) {
                continue;
            }
            format!("{OFF}\n{old}")
        } else {
            format!("{}{}{}", &now[..b.start], guarded(&old[a.start..a.end]), &now[b.end..])
        };
        write(&path, text.as_bytes())?;
        done.push(f.entry);
    }
    Ok(done)
}

/// Lay out the split's source at `folder`, writing the style the first time.
pub fn format(folder: &Path, cancel: &Cancel) -> Result<Formatted, ToolError> {
    if !kept(folder) {
        write(&folder.join(STYLE), STYLE_TEXT.as_bytes())?;
    }
    let cpp = split_is_cpp(folder);
    let mut done = Formatted::default();
    let mut files: Vec<(PathBuf, String, &'static Language)> = Vec::new();
    for dir in [DRAFTS, "src", "include"] {
        let mut here: Vec<PathBuf> = std::fs::read_dir(folder.join(dir)).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.is_file()).collect();
        here.sort();
        // context.h is the split's own, written again by each.
        for p in here.into_iter().filter(|p| !p.ends_with("context.h")) {
            let Some(l) = lookup::language_of(&p.to_string_lossy(), cpp) else { continue };
            if !l.clang_format {
                done.others += 1;
                continue;
            }
            let text = std::fs::read_to_string(&p).map_err(|e| ToolError::io(p.display(), e))?;
            files.push((p, text, l));
        }
    }
    let program = formatter(folder);
    let mut failed = None;
    for some in files.chunks(AT_ONCE) {
        let stop = cancel.clone();
        let ran = Process::new(&program)
            .args(
                std::iter::once("-i".to_string())
                    .chain(std::iter::once("--style=file".to_string()))
                    .chain(some.iter().map(|f| f.0.strip_prefix(folder).unwrap_or(&f.0).display().to_string())),
            )
            .cwd(folder.to_path_buf())
            .timeout(TIME)
            .cancel_when(move || stop())
            .run()
            .map_err(|e| {
                ToolError::new(ErrorCode::FeatureMissing, format!("clang-format couldn't be run ({}).", e.message))
                    .with_remediation("Install LLVM's clang-format, or the clang toolchain Craft Anything offers in Settings, Engines.")
            });
        let ran = match ran {
            Ok(r) if r.success => continue,
            Ok(r) => {
                ToolError::new(ErrorCode::ProgramFailed, format!("clang-format failed: {}", r.stderr_text().lines().take(5).collect::<Vec<_>>().join("\n")))
            }
            Err(e) => e,
        };
        failed = Some(ran);
        break;
    }
    for (p, was, language) in &files {
        let now = std::fs::read_to_string(p).map_err(|e| ToolError::io(p.display(), e))?;
        if now == *was {
            continue;
        }
        if failed.is_some() || !same_code(was, &now, language) {
            write(p, was.as_bytes())?;
            done.left.push(p.strip_prefix(folder).unwrap_or(p).display().to_string());
            continue;
        }
        done.changed += 1;
    }
    failed.map_or(Ok(done), Err)
}

fn native_match_format(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: FormatParams = parse_params(params)?;
    let folder = PathBuf::from(&p.folder);
    if !folder.is_absolute() {
        return Err(ToolError::invalid("folder must be an absolute path (a split's folder)"));
    }
    let done = format(&folder, &super::cancel_of(ctx))?;
    Ok(ToolOutput::Value(json!({
        "summary": format!("Laid out {} files{}. It is done again before each commit from now on.", done.changed, if done.others > 0 { format!("; {} are in a language with no formatter here", done.others) } else { String::new() }),
        "changed": done.changed,
        "no_formatter": done.others,
        "left_as_they_were": done.left,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_formatter_is_kept_off_what_is_between_its_marks() {
        let text = format!("int a;\n{}\nint b;", guarded("int f() { return 1; }"));
        assert!(left_alone(&text, text.find("int f").unwrap()));
        assert!(!left_alone(&text, 0) && !left_alone(&text, text.find("int b").unwrap()));
    }

    #[test]
    fn layout_is_told_from_code() {
        let cpp = lookup::language("C++").unwrap();
        let same = |a: &str, b: &str| same_code(a, b, cpp);
        assert!(same("int f(int* a)\n{\n    return *a;\n}\n#define X 1\nint g;", "int f(int *a) { return *a; }\n#define X 1\nint g;"));
        assert!(!same("f(\"one two\");", "f(\"one \"\n  \"two\");"), "a compiler can tell text broken in two");
        assert!(same("/* one long line */\nint x; // why", "/* one long\n * line */\nint x;"), "comments are no code");
        assert!(same("f(\"/* no */\");", "f(\"/* no */\");") && !same("f(\"/* a */\");", "f(\"/* b */\");"));
        assert!(!same("a - -b", "a--b"));
        assert!(!same("f(\"a b\")", "f(\"ab\")"));
        assert!(!same("#define X 1\nint g;", "#define X 1 int g;"));
    }
}

//! What instruction matching knows of each source language, in one place: how its comments, strings
//! and layout read, the marks a model writes its code blocks with, and what this harness can do
//! with its text; and of each compiler and processor where the text of either is read. The rest of
//! the matching code asks here and does without what has no entry, rather than taking every
//! program for C on x86.

use std::path::Path;

/// One source language.
#[derive(Debug, PartialEq)]
pub struct Language {
    /// Its name, as a person and a model read it.
    pub name: &'static str,
    /// Its files' extensions, lower case.
    pub extensions: &'static [&'static str],
    /// The marks of a code block in it (```` ```c ````), the one to ask for first.
    pub fences: &'static [&'static str],
    pub line_comments: &'static [&'static str],
    pub block_comments: &'static [(&'static str, &'static str)],
    /// Whether a block comment holds others.
    pub nested_comments: bool,
    pub quotes: &'static [char],
    /// Whether `\` escapes the next character in a string (Pascal and Fortran double the quote).
    pub escapes: bool,
    /// Whether upper and lower case are the same name.
    pub any_case: bool,
    /// Whether where a line starts and ends says something (Fortran's statements).
    pub lines_matter: bool,
    /// Lines starting with this are the preprocessor's: they end with their line.
    pub directive: Option<char>,
    /// Whether [`super::small_model`] can take its source apart (`items`), which splicing an
    /// answer into a split needs.
    pub taken_apart: bool,
    /// Words its older compilers don't know, and what was written before them.
    pub before_words: &'static [(&'static str, &'static str)],
    /// Whether clang-format lays it out ([`super::format`]).
    pub clang_format: bool,
    /// The decompiler's own names of types and what the language calls each, when the decompiler
    /// writes its pseudo-code in it.
    pub decompiled: Option<&'static [(&'static str, &'static str)]>,
    /// What declares the decompiler's `code`, the type of a function it knows only the address of.
    pub decompiled_code: &'static str,
}

/// Ghidra's types, in words every C compiler has.
const GHIDRA_TYPES: &[(&str, &str)] = &[
    ("undefined", "char"),
    ("undefined1", "char"),
    ("undefined2", "short"),
    ("undefined4", "int"),
    // As C99 has it: a compiler from before it has its own word.
    ("undefined8", "unsigned long long"),
    ("ulonglong", "unsigned long long"),
    ("longlong", "long long"),
    ("byte", "unsigned char"),
    ("uchar", "unsigned char"),
    ("ushort", "unsigned short"),
    ("uint", "unsigned int"),
    ("ulong", "unsigned long"),
    ("float10", "long double"),
    ("bool", "int"),
    ("true", "1"),
    ("false", "0"),
];

const C: Language = Language {
    name: "C",
    extensions: &["c"],
    fences: &["c", "h"],
    line_comments: &["//"],
    block_comments: &[("/*", "*/")],
    nested_comments: false,
    quotes: &['"', '\''],
    escapes: true,
    any_case: false,
    lines_matter: false,
    directive: Some('#'),
    taken_apart: true,
    before_words: &[],
    clang_format: true,
    decompiled: Some(GHIDRA_TYPES),
    decompiled_code: "typedef int code();",
};

/// The languages known, C first.
pub const LANGUAGES: &[Language] = &[
    C,
    Language {
        name: "C++",
        before_words: &[("nullptr", "0")],
        extensions: &["cpp", "cc", "cxx", "hpp", "hh", "hxx", "inl"],
        fences: &["cpp", "c++", "cxx"],
        decompiled_code: "typedef int code(...);",
        ..C
    },
    Language { name: "Objective-C", extensions: &["m", "mm"], fences: &["objc", "objective-c"], taken_apart: false, decompiled: None, ..C },
    Language {
        name: "Pascal",
        extensions: &["pas", "dpr", "pp", "p"],
        fences: &["pascal", "delphi"],
        block_comments: &[("{", "}"), ("(*", "*)")],
        quotes: &['\''],
        escapes: false,
        any_case: true,
        directive: None,
        taken_apart: false,
        clang_format: false,
        decompiled: None,
        ..C
    },
    Language {
        name: "Fortran",
        extensions: &["f", "for", "f77", "f90"],
        fences: &["fortran"],
        line_comments: &["!"],
        block_comments: &[],
        escapes: false,
        any_case: true,
        lines_matter: true,
        directive: None,
        taken_apart: false,
        clang_format: false,
        decompiled: None,
        ..C
    },
    Language {
        name: "Rust",
        extensions: &["rs"],
        fences: &["rust", "rs"],
        nested_comments: true,
        // `'` starts a lifetime too, so it can't be read as a string's start.
        quotes: &['"'],
        directive: None,
        taken_apart: false,
        clang_format: false,
        decompiled: None,
        ..C
    },
];

/// The language called `name`.
pub fn language(name: &str) -> Option<&'static Language> {
    LANGUAGES.iter().find(|l| l.name.eq_ignore_ascii_case(name))
}

/// The language a source file is in, by its extension: a `.h` is C++ in a C++ program. `None` for
/// one with no entry.
pub fn language_of(source: &str, program_cpp: bool) -> Option<&'static Language> {
    let ext = Path::new(source).extension()?.to_string_lossy().to_ascii_lowercase();
    if ext == "h" {
        return language(if program_cpp { "C++" } else { "C" });
    }
    LANGUAGES.iter().find(|l| l.extensions.contains(&ext.as_str()))
}

/// The operations that call a function by its address, as the split's assembly writes them for
/// each processor. None is another's operation for something else.
const CALLS: &[(&str, &[&str])] = &[
    ("x86", &["call", "calll", "callq"]),
    ("ARM", &["bl", "blx"]),
    ("MIPS", &["jal"]),
    ("PowerPC", &["bl"]),
    ("68000", &["jsr", "bsr", "bsr.l", "bsr.w", "bsr.s", "jbsr"]),
];

/// Whether `operation` calls the function its operand names.
pub fn calls_directly(operation: &str) -> bool {
    CALLS.iter().any(|(_, ops)| ops.contains(&operation))
}

/// `source` as two writings of the same code are compared: its comments left out, and the space
/// between its words that means nothing to `language`. With no entry for the language, only the
/// ends of lines and blank lines are taken as meaning nothing.
pub fn same_code(language: Option<&Language>, source: &str) -> String {
    let source = source.replace("\r\n", "\n");
    let lines = |s: &str| s.lines().map(str::trim_end).filter(|l| !l.is_empty()).collect::<Vec<_>>().join("\n");
    let Some(l) = language else { return lines(&source) };
    let mut out = String::with_capacity(source.len());
    // What was between the last thing kept and this: a space, or a line's end that matters.
    let mut gap: Option<char> = None;
    let mut directive = false;
    let mut rest = source.as_str();
    while let Some(c) = rest.chars().next() {
        if let Some(mark) = l.line_comments.iter().find(|m| rest.starts_with(**m)) {
            rest = rest[mark.len()..].find('\n').map_or("", |n| &rest[mark.len() + n..]);
            gap = gap.or(Some(' '));
            continue;
        }
        if let Some((open, close)) = l.block_comments.iter().find(|(o, _)| rest.starts_with(*o)) {
            rest = past_comment(rest, open, close, l.nested_comments);
            gap = gap.or(Some(' '));
            continue;
        }
        if c == '\n' && (l.lines_matter || directive) {
            gap = Some('\n');
            directive = false;
        } else if c.is_whitespace() {
            gap = gap.or(Some(' '));
        } else {
            let starts_line = out.is_empty() || source[..source.len() - rest.len()].rsplit('\n').next().is_some_and(|b| b.trim().is_empty());
            if Some(c) == l.directive && starts_line {
                directive = true;
                if !out.is_empty() {
                    gap = Some('\n');
                }
            }
            if let (Some(g), Some(last)) = (gap.take(), out.chars().last())
                && (g == '\n' || directive || needs_space(last, c))
            {
                out.push(g);
            }
            if l.quotes.contains(&c) {
                let end = past_string(rest, c, l.escapes);
                out.push_str(&rest[..end]);
                rest = &rest[end..];
                continue;
            }
            if l.any_case { out.extend(c.to_lowercase()) } else { out.push(c) }
        }
        rest = &rest[c.len_utf8()..];
    }
    out
}

/// Whether `a` then `b` read otherwise with no space between them: two words, or two operators
/// that would join (`a - -b`).
fn needs_space(a: char, b: char) -> bool {
    let word = |c: char| c.is_alphanumeric() || c == '_' || c == '$';
    let operator = |c: char| "+-*/%&|<>=!^:.?#".contains(c);
    (word(a) && word(b)) || (operator(a) && operator(b))
}

fn past_comment<'a>(text: &'a str, open: &str, close: &str, nested: bool) -> &'a str {
    let mut at = open.len();
    let mut depth = 1;
    while let Some(c) = text[at..].chars().next() {
        if text[at..].starts_with(close) {
            at += close.len();
            depth -= 1;
            if depth == 0 {
                return &text[at..];
            }
        } else if nested && text[at..].starts_with(open) {
            at += open.len();
            depth += 1;
        } else {
            at += c.len_utf8();
        }
    }
    ""
}

/// Where the string `text` starts with ends (at its line's end when it isn't closed).
fn past_string(text: &str, quote: char, escapes: bool) -> usize {
    let mut chars = text.char_indices().skip(1);
    while let Some((i, c)) = chars.next() {
        if c == '\n' {
            return i;
        }
        if c == '\\' && escapes {
            chars.next();
        } else if c == quote {
            return i + c.len_utf8();
        }
    }
    text.len()
}

/// How a compiler says which source line made which code, when asked in a second compile of the
/// same file ([`super::hybrid`] keeps that compile's code out of the build).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineInfo {
    /// Microsoft's listing of source beside code, written to the file `{listing}` names.
    Listing(&'static [&'static str]),
    /// Debug information in the object.
    Dwarf(&'static [&'static str]),
}

/// An error a compiler gives whose words don't say what the compiler wants, and what it means.
/// It explains the compiler, never what the source should be.
pub struct ErrorNote {
    /// What the compiler's output holds, as a regular expression.
    pub says: &'static str,
    /// The languages it means this in; empty for all.
    pub languages: &'static [&'static str],
    pub means: &'static str,
}

/// What is known of one compiler family beyond the catalogue's.
pub struct CompilerFacts {
    /// The families (as toolchain.json names them) it is true of.
    pub families: &'static [&'static str],
    /// `None` where asking for lines changes the code, or the object's kind isn't read here.
    pub lines: Option<LineInfo>,
    /// The file beside the compiler its instructions are chosen in, when it isn't the program
    /// itself ([`super::inside`]).
    pub optimiser: Option<&'static str>,
    pub errors: &'static [ErrorNote],
}

/// Said when C calls a system interface's method as C++ does.
const C_METHODS: &str =
    "C has no methods: an interface's are in the table it points to, and the object is the first argument (`object->lpVtbl->Method(object, x)`)";

/// Said when a call has more or fewer arguments than its function is declared with. FDNY's
/// LogLastError was declared with two by an answer that didn't match, and prints like printf.
const ANOTHER_COUNT: &str = "the function called is declared with another number of parameters than this call gives, and that declaration can be an earlier answer's guess: count what the original pushes for each call of it. Where the calls differ in number and the caller takes the arguments off (`add $n,%esp` after it), it takes a variable number: declare it again in your answer with the first ones and `...` (`void Log(const char *, ...);`)";

/// Said when what is called has no function type. Three of FDNY's answers for one function failed on
/// calls through a Direct3D object, with only the compiler's words to go by.
pub(super) const NOT_A_FUNCTION: &str = "what is called there isn't declared as a function or a pointer to one. For a call through an object's table of functions (`call *0x14(%edx)` after `mov (%eax),%edx`), declare the table as a struct whose members are pointers to functions, each with its parameters and calling convention (`int (__stdcall *Method)(struct TObject *, int);`, at the offset called), the object as a struct whose first member points to that table, and call `object->table->Method(object, x)`";

const BLOCK_START: &str = "this compiler's C takes declarations only at the start of a block, before its first statement";

/// The compilers known.
pub const COMPILERS: &[CompilerFacts] = &[
    CompilerFacts {
        families: &["msvc"],
        lines: Some(LineInfo::Listing(&["/FAsc", "/Fa{listing}"])),
        optimiser: Some("c2.dll"),
        errors: &[
            ErrorNote { says: r"C2143[^\n]*missing ';' before 'type'", languages: &["C"], means: BLOCK_START },
            ErrorNote { says: r"C2064", languages: &["C", "C++"], means: NOT_A_FUNCTION },
            ErrorNote { says: r"C2039[^\n]*is not a member of 'I[A-Z]", languages: &["C"], means: C_METHODS },
            ErrorNote { says: r"C2197|C2198|C2660", languages: &["C", "C++"], means: ANOTHER_COUNT },
            ErrorNote {
                says: r"C2275",
                languages: &["C"],
                means: "a type's name is used where an expression goes: in C, usually a declaration after a statement, as this compiler takes declarations only at the start of a block",
            },
            ErrorNote { says: r"C2371", languages: &[], means: "the name was declared before, there or in a header it includes, with another type" },
            ErrorNote { says: r"C2037", languages: &[], means: "the structure is only named so far: its members aren't declared before this line" },
            ErrorNote { says: r"C2109", languages: &[], means: "the value before the [ is a number or a structure there, not a pointer or an array" },
            ErrorNote {
                says: r"C2105|C2106",
                languages: &[],
                means: "what is changed there isn't a variable: an array's name can't be changed (one declared `extern int X[];` is a number when the function counts with it: declare it again as `extern int X;`), nor a cast's result (`((int *)p)++` is written `p = (char *)((int *)p + 1)`)",
            },
            ErrorNote { says: r"C2061", languages: &[], means: "a name isn't known as a type at that line: it is declared later, or not at all" },
        ],
    },
    CompilerFacts {
        families: &["gcc", "clang", "mingw", "agbcc"],
        lines: Some(LineInfo::Dwarf(&["-g"])),
        optimiser: None,
        errors: &[
            ErrorNote {
                says: r"(?:parse|syntax) error before",
                languages: &["C"],
                means: "old GCC says this of a name it doesn't know as a type, and of a declaration after a statement: its C takes declarations only at the start of a block",
            },
            ErrorNote {
                says: r"(?:dereferencing pointer to|invalid use of|has) incomplete type",
                languages: &[],
                means: "the structure is only named so far: its members aren't declared before this line",
            },
            ErrorNote {
                says: r"conflicting types for",
                languages: &[],
                means: "the name was declared before, there or in a header it includes, with another type",
            },
        ],
    },
    // Its -g turns the optimiser off.
    CompilerFacts { families: &["ido"], lines: None, optimiser: None, errors: &[] },
    CompilerFacts {
        families: &["borland"],
        lines: None,
        optimiser: None,
        errors: &[ErrorNote { says: r"(?i)declaration is not allowed here", languages: &["C"], means: BLOCK_START }],
    },
];

/// What is known of the compiler family `family`.
pub fn compiler(family: &str) -> Option<&'static CompilerFacts> {
    COMPILERS.iter().find(|c| c.families.contains(&family))
}

/// What the errors in `output` mean, each once, for a compiler and language with an entry.
pub fn error_notes(family: &str, language: Option<&Language>, output: &str) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    for e in compiler(family).map(|c| c.errors).unwrap_or_default() {
        let here = e.languages.is_empty() || language.is_some_and(|l| e.languages.contains(&l.name));
        if here && !out.contains(&e.means) && regex::Regex::new(e.says).is_ok_and(|r| r.is_match(output)) {
            out.push(e.means);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Comments and layout don't make code another code; a string's spaces, a name or an operator do.
    #[test]
    fn the_same_code_written_out_again_is_the_same() {
        let c = language("C");
        let a = "#define N 4\nint f(int a)\n{\n\treturn a - -N; /* four */\n}\n";
        assert_eq!(same_code(c, a), same_code(c, "// f\n#define N 4\r\nint  f( int a ) { return a - -N; }"));
        assert_ne!(same_code(c, a), same_code(c, "#define N 4\nint f(int a) { return a--N; }"));
        assert_ne!(same_code(c, "p(\"a  b\");"), same_code(c, "p(\"a b\");"));
        assert_ne!(same_code(c, "p(\"/* x */\");"), same_code(c, "p(\"\");"));
        assert_ne!(same_code(c, "#define N\nint x;"), same_code(c, "#define N int x;"), "a directive ends with its line");
    }

    /// Each language is read by its own entry, and one with none keeps everything but blank ends.
    #[test]
    fn each_language_is_read_by_its_own_rules() {
        let pascal = language_of("Unit1.pas", false);
        assert_eq!(same_code(pascal, "Begin { go }\n  X := 'It''s'; (* set *)\nend;"), same_code(pascal, "begin x := 'It''s'; end;"));
        let fortran = language_of("a.f90", false);
        assert_ne!(same_code(fortran, "x = 1\ny = 2"), same_code(fortran, "x = 1 y = 2"));
        assert_eq!(same_code(fortran, "X = 1 ! one\ny = 2"), same_code(fortran, "x = 1\ny = 2"));
        let rust = language_of("a.rs", false);
        assert_eq!(same_code(rust, "/* a /* b */ c */ fn f<'a>() {}"), same_code(rust, "fn f<'a>() {}"));
        assert_eq!(language_of("x.zzz", false), None);
        assert_ne!(same_code(None, "a { b }"), same_code(None, "a"));
        assert_eq!(same_code(None, "a  \n\nb"), "a\nb");
        assert_eq!(language_of("SArray.h", true).map(|l| l.name), Some("C++"));
    }

    /// An error is explained for the compiler and language it means that in, and nothing is said
    /// for a compiler with no entry.
    #[test]
    fn a_compilers_error_is_explained_by_its_own_entry() {
        let out = "x.c(95) : error C2143: syntax error : missing ';' before 'type'";
        let notes = |family: &str, l: &str, out: &str| error_notes(family, language(l), out);
        assert!(notes("msvc", "C", out).iter().any(|n| n.contains("start of a block")));
        assert!(notes("msvc", "C++", out).is_empty(), "C++ takes them anywhere");
        assert!(notes("msvc", "C", "error C2143: syntax error : missing ')' before ';'").is_empty());
        assert!(notes("msvc", "C", "x.c(9) : error C2064: term does not evaluate to a function").iter().any(|n| n.contains("table->Method")));
        assert!(notes("msvc", "C", "x.c(9) : error C2198: 'Log' : too few actual parameters").iter().any(|n| n.contains("variable number")));
        assert!(notes("msvc", "C", "x.c(9) : error C2039: 'Blt' : is not a member of 'ISurface7'").iter().any(|n| n.contains("lpVtbl->Method")));
        assert!(notes("msvc", "C", "x.c(9) : error C2039: 'x' : is not a member of 'Item'").is_empty());
        assert!(notes("msvc", "C", "x.c(9) : error C2105: '++' needs l-value").iter().any(|n| n.contains("array's name")));
        assert!(!notes("agbcc", "C", "a.c:3: parse error before `int'").is_empty());
        assert!(notes("watcom", "C", out).is_empty());
        for e in COMPILERS.iter().flat_map(|c| c.errors) {
            assert!(regex::Regex::new(e.says).is_ok(), "{}", e.says);
        }
    }
}

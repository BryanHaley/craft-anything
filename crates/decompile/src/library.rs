//! What the C library's functions take and give: compilers know them by name and treat many of
//! them their own way, so a call of one is written as the source had it.

use crate::shape::Gives;
use crate::tree::Ty;

/// One letter each, the result first: `v` nothing, `i` `int`, `l` `long`, `u` a size, `q` eight
/// bytes, `p` `void *`, `P` `const void *`, `s` `char *`, `S` `const char *`, `f` `float`, `d`
/// `double`. `.` is any number more, `#` a function that only works on its arguments.
const TABLE: &str = "
memcpy ppPu;memmove ppPu;memset ppiu;memcmp iPPu;memchr pPiu;mempcpy ppPu;strcpy ssS;strncpy ssSu;strcat ssS;strncat ssSu;stpcpy ssS
strcmp iSS;strncmp iSSu;strcoll iSS;strcasecmp iSS;strncasecmp iSSu;strchr sSi;strrchr sSi;strstr sSS;strpbrk sSS;strspn uSS;strcspn uSS;strlen uS
strnlen uSu;strdup sS;strndup sSu;strtok ssS;strerror si;strxfrm usSu
malloc pu;calloc puu;realloc ppu;free vp;exit vi;_exit vi;_Exit vi;abort v;atexit ip;atoi iS;atol lS;atoll qS;atof dS;strtol lSpi;strtoul lSpi;strtoll qSpi;strtoull qSpi
strtod dSp;strtof fSp;abs ii#;labs ll#;llabs qq#;rand i;srand vi;getenv sS;system iS;qsort vpuup;bsearch pPPuup;mktemp ss;mkstemp is
printf iS.;fprintf ipS.;sprintf isS.;snprintf isuS.;vprintf iSp;vfprintf ipSp;vsprintf isSp;vsnprintf isuSp;scanf iS.;fscanf ipS.;sscanf iSS.
puts iS;putchar ii;putc iip;fputc iip;fputs iSp;getc ip;fgetc ip;getchar i;fgets ssip;gets ss;ungetc iip;fopen pSS;freopen pSSp;fdopen piS;fclose ip;fflush ip
fread upuup;fwrite uPuup;fseek ipli;fseeko ipli;ftell lp;ftello lp;rewind vp;feof ip;ferror ip;clearerr vp;fileno ip;setbuf vpp;setvbuf ippiu;perror vS;remove iS;rename iSS
tmpfile p;tmpnam ss;_IO_putc iip;_IO_getc ip;__uflow ip;__overflow ipi
__ctype_b_loc p#;__ctype_tolower_loc p#;__ctype_toupper_loc p#;__errno_location p#;_errno p
isalnum ii;isalpha ii;iscntrl ii;isdigit ii;isgraph ii;islower ii;isprint ii;ispunct ii;isspace ii;isupper ii;isxdigit ii;tolower ii;toupper ii
sin dd;cos dd;tan dd;asin dd;acos dd;atan dd;atan2 ddd;sinh dd;cosh dd;tanh dd;exp dd;log dd;log10 dd;log2 dd;exp2 dd;pow ddd;sqrt dd;cbrt dd;ceil dd;floor dd;fabs dd#;fmod ddd
hypot ddd;round dd;trunc dd;rint dd;nearbyint dd;ldexp ddi;frexp ddp;modf ddp;fmax ddd;fmin ddd;copysign ddd#;scalbn ddi;lround ld;lrint ld
sinf ff;cosf ff;tanf ff;asinf ff;acosf ff;atanf ff;atan2f fff;expf ff;logf ff;log10f ff;log2f ff;powf fff;sqrtf ff;ceilf ff;floorf ff;fabsf ff#;fmodf fff
hypotf fff;roundf ff;truncf ff;rintf ff;ldexpf ffi;fmaxf fff;fminf fff;copysignf fff#
time lp;clock l;difftime dll;mktime lp;localtime pp;gmtime pp;asctime sp;ctime sp;strftime usuSp;setlocale siS;localeconv p;signal pip;raise ii
open iSi.;close ii;read lipu;write liPu;lseek lili;unlink iS;isatty ii;access iSi;sleep ii;getpid i;dlopen pSi;dlsym ppS;dlclose ip;dlerror s
setjmp ip;_setjmp ip;__sigsetjmp ipi;longjmp vpi;_longjmp vpi;siglongjmp vpi;__isoc99_sscanf iSS.;__isoc99_fscanf ipS.;__isoc99_scanf iS.
";

/// What's known of one function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Known {
    pub name: &'static str,
    signature: &'static str,
    /// A `long` has two words ([`crate::short`]).
    short: bool,
}

/// A function by the name a program's symbol table has for it.
pub fn known(name: &str) -> Option<Known> {
    let of = |n: &str| {
        TABLE.split([';', '\n']).filter_map(|e| e.split_once(' ')).find(|e| e.0 == n).map(|(name, signature)| Known { name, signature, short: false })
    };
    of(name).or_else(|| of(name.strip_prefix('_')?)).or_else(|| of_arm(name))
}

/// What ARM's compilers call where the source has one of these and does nothing with what it gives
/// back: that's for whole words also, and gives nothing.
fn of_arm(name: &str) -> Option<Known> {
    let (name, signature) = match name.strip_suffix("_w").unwrap_or(name) {
        "__rt_memcpy" => ("memcpy", "vpPu"),
        "__rt_memmove" => ("memmove", "vpPu"),
        "__rt_memset" => ("memset", "vpiu"),
        CLEARS => (CLEARS, "vpu"),
        _ => return None,
    };
    Some(Known { name, signature, short: false })
}

/// What ARM's compilers call for a `memset` with nothing.
pub const CLEARS: &str = "__rt_memclr";

/// Functions Visual C++ may put in place of a call of theirs, so that a call of the library's own
/// has to go by another name, and one it calls by itself to end objects.
pub fn in_place(name: &str) -> bool {
    const ALL: &str = " memcpy memset memcmp memmove strcpy strcat strcmp strlen strset abs labs fabs sin cos tan asin acos atan atan2 sinh cosh tanh exp log log10 pow sqrt fmod ceil floor hypot atexit ";
    ALL.contains(&format!(" {} ", name.trim_start_matches('_').trim_end_matches('f'))) || ALL.contains(&format!(" {} ", name.trim_start_matches('_')))
}

/// Whether a function gives new memory.
pub fn allots(name: &str) -> bool {
    matches!(name.trim_start_matches('_'), "malloc" | "calloc")
}

/// Whether what a function gives back is seldom looked at.
pub fn ignored(name: &str) -> bool {
    let rest = name.trim_start_matches('_');
    rest.ends_with("printf")
        || rest.ends_with("printf_chk")
        || ["memcpy", "memmove", "memset", "strcpy", "strncpy", "strcat", "strncat"].iter().any(|n| rest.trim_end_matches("_chk") == *n)
        || matches!(rest, "puts" | "fputs" | "putc" | "fputc" | "putchar" | "fwrite" | "fclose" | "fflush" | "setvbuf" | "remove" | "unlink")
}

/// Whether Visual C++ and Clang know by themselves that a function gives back its first argument.
pub fn echoes(name: &str) -> bool {
    matches!(name, "memcpy" | "memset" | "strcpy" | "strcat")
}

impl Known {
    /// The same where a `long` has two words, or not.
    pub fn with_words(self, short: bool) -> Self {
        Self { short, ..self }
    }

    /// It takes any number of arguments after those named.
    pub fn varargs(self) -> bool {
        self.signature.contains('.')
    }

    fn letters(self) -> impl Iterator<Item = char> {
        self.signature.chars().filter(|c| !matches!(c, '.' | '#'))
    }

    /// Each named argument's type, where a word has so many bytes.
    pub fn takes(self, word: u32) -> Vec<Ty> {
        self.letters().skip(1).map(|c| ty(c, word, self.short)).collect()
    }

    pub fn gives(self, word: u32) -> Gives {
        match self.letters().next().map(|c| ty(c, word, self.short)) {
            Some(Ty::Float(n)) => Gives::Real(n),
            Some(Ty::Int(8, _)) if word == 4 => Gives::Long,
            Some(Ty::Int(n, _)) => Gives::Int(n),
            _ => Gives::Nothing,
        }
    }

    /// The types a format text asks for after the named arguments, where it takes one.
    pub fn asks(self, format: &str, long: u32, word: u32) -> Option<Vec<Ty>> {
        let scans = self.name.contains("scanf");
        (self.varargs() && (scans || self.name.contains("printf"))).then(|| asked(format, scans, long, word))?
    }

    /// The type an argument is written with where it isn't a plain number.
    pub fn pointer(self, k: usize) -> Option<&'static str> {
        self.letters().nth(k + 1).filter(|c| matches!(c, 'p' | 'P' | 's' | 'S')).map(|c| spelled(c, ""))
    }

    pub fn gives_pointer(self) -> bool {
        // As it's declared.
        let own = known(self.name).unwrap_or(self);
        own.letters().next().is_some_and(|c| matches!(c, 'p' | 's'))
    }

    /// Its declaration, given how a size and a number of eight bytes are spelled.
    pub fn declared(self, size: &str, long: &str, attributes: bool) -> String {
        // As the source has it, whatever the compiler called instead.
        if let Some(own) = known(self.name).filter(|k| k.signature != self.signature) {
            return own.with_words(self.short).declared(size, long, attributes);
        }
        let one = |c: char| if c == 'q' { long.to_string() } else { spelled(c, size).to_string() };
        let mut all = self.letters().map(one);
        let gives = all.next().unwrap_or_default();
        let mut takes: Vec<String> = all.collect();
        if self.varargs() {
            takes.push("...".into());
        }
        let takes = if takes.is_empty() { "void".into() } else { takes.join(", ") };
        let pure = if attributes && self.signature.contains('#') { " __attribute__((const))" } else { "" };
        format!("{gives} {}({takes}){pure}", self.name)
    }
}

/// The types of the arguments a format asks for; none when it can't be told.
fn asked(format: &str, scans: bool, long: u32, word: u32) -> Option<Vec<Ty>> {
    let b = format.as_bytes();
    let (mut out, mut k) = (Vec::new(), 0);
    while k < b.len() {
        if b[k] != b'%' {
            k += 1;
            continue;
        }
        k += 1;
        if b.get(k) == Some(&b'%') {
            k += 1;
            continue;
        }
        let (mut size, mut kept) = (4, true);
        loop {
            match *b.get(k)? {
                b'*' if scans => kept = false,
                b'*' => out.push(Ty::Int(4, true)),
                b'-' | b'+' | b' ' | b'#' | b'\'' | b'.' | b'0'..=b'9' | b'h' => {}
                b'l' if b.get(k + 1) == Some(&b'l') => (size, k) = (8, k + 1),
                b'l' => size = long,
                b'j' | b'q' => size = 8,
                b'z' | b't' => size = word,
                b'I' if b[k..].starts_with(b"I64") => (size, k) = (8, k + 2),
                b'I' if b[k..].starts_with(b"I32") => k += 2,
                b'I' => size = word,
                _ => break,
            }
            k += 1;
        }
        let kind = match (scans, b[k]) {
            (true, b'[') => {
                k += 1;
                k += usize::from(b.get(k) == Some(&b'^'));
                k += 1 + b.get(k + 1..)?.iter().position(|c| *c == b']')?;
                Ty::Int(word, true)
            }
            (true, _) | (_, b's' | b'p' | b'n') => Ty::Int(word, true),
            (_, b'd' | b'i' | b'u' | b'x' | b'X' | b'o') => Ty::Int(size, true),
            (_, b'c') => Ty::Int(4, true),
            (_, b'e' | b'E' | b'f' | b'F' | b'g' | b'G' | b'a' | b'A') => Ty::Float(8),
            _ => return None,
        };
        if kept {
            out.push(kind);
        }
        k += 1;
    }
    Some(out)
}

fn ty(c: char, word: u32, short: bool) -> Ty {
    match c {
        'l' if short => Ty::Int(8, true),
        'v' => Ty::Void,
        'i' => Ty::Int(4, true),
        'q' => Ty::Int(8, true),
        'f' => Ty::Float(4),
        'd' => Ty::Float(8),
        'u' => Ty::Int(word, false),
        _ => Ty::Int(word, true),
    }
}

fn spelled(c: char, size: &str) -> &str {
    match c {
        'v' => "void",
        'l' => "long",
        'u' => size,
        'p' => "void *",
        'P' => "const void *",
        's' => "char *",
        'S' => "const char *",
        'f' => "float",
        'd' => "double",
        _ => "int",
    }
}

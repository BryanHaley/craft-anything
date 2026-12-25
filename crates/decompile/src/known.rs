//! Functions of C's library by name: what each takes and gives back, as its header says. A call then
//! has the arguments it was written with, and a compiler that knows the function treats it as it did.

/// What a parameter or a result is, and how it's spelled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum What {
    Nothing,
    /// A whole number of so many bytes.
    Int(u32),
    Real(u32),
    Pointer(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Known {
    pub name: &'static str,
    /// Its declaration, `size_t` and `time_t` left in it.
    pub text: &'static str,
    pub gives: What,
    pub params: Vec<What>,
    pub varargs: bool,
    /// Gives the same for the same arguments, whatever is in memory.
    pub always: bool,
    /// Its last fixed parameter says what comes after: how `printf` or `scanf` does.
    pub format: Option<Format>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Print,
    Scan,
}

/// A function's declaration, by the name its library has it under.
pub fn known(name: &str, long: u32, word: u32) -> Option<Known> {
    let find = |n: &str| LIST.lines().map(str::trim).filter(|l| !l.is_empty()).find(|l| called(l) == n);
    let line = find(name).or_else(|| find(name.strip_prefix('_')?))?;
    let (always, text) = line.strip_prefix("const: ").map_or((false, line), |l| (true, l));
    let name = called(line);
    let open = text.find('(')?;
    let list = text[open + 1..].strip_suffix(')')?;
    let mut params = Vec::new();
    let mut varargs = false;
    for p in list.split(',').map(str::trim) {
        match p {
            "void" | "" => {}
            "..." => varargs = true,
            p => params.push(what(p, long, word)),
        }
    }
    let format = varargs.then(|| if name.contains("scanf") { Format::Scan } else { Format::Print }).filter(|_| name.contains("printf") || name.contains("scanf"));
    Some(Known { name, text, gives: what(text[..open].strip_suffix(name)?.trim(), long, word), params, varargs, always, format })
}

/// Whether what a function gives back is seldom looked at.
pub fn ignored(name: &str) -> bool {
    let rest = name.trim_start_matches('_');
    rest.ends_with("printf")
        || rest.ends_with("printf_chk")
        || ["memcpy", "memmove", "memset", "strcpy", "strncpy", "strcat", "strncat"].iter().any(|n| rest.trim_end_matches("_chk") == *n)
        || matches!(rest, "puts" | "fputs" | "putc" | "fputc" | "putchar" | "fwrite" | "fclose" | "fflush" | "setvbuf" | "remove" | "unlink")
}

/// The name in a declaration.
fn called(line: &str) -> &str {
    let head = line.split('(').next().unwrap_or_default();
    head.rsplit([' ', '*']).next().unwrap_or_default()
}

fn what(t: &'static str, long: u32, word: u32) -> What {
    match t {
        _ if t.contains('*') => What::Pointer(t),
        "void" => What::Nothing,
        "double" => What::Real(8),
        "float" => What::Real(4),
        "size_t" | "time_t" => What::Int(word),
        "long" | "unsigned long" => What::Int(long),
        "long long" | "unsigned long long" => What::Int(8),
        _ => What::Int(4),
    }
}

/// The kinds of the arguments a format asks for; none when it can't be told.
pub fn asked(format: &str, how: Format, long: u32, word: u32) -> Option<Vec<What>> {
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
                b'*' if how == Format::Scan => kept = false,
                b'*' => out.push(What::Int(4)),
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
        let kind = match (how, b[k]) {
            (Format::Scan, b'[') => {
                k += 1;
                k += usize::from(b.get(k) == Some(&b'^'));
                k += 1 + b.get(k + 1..)?.iter().position(|c| *c == b']')?;
                What::Pointer("void *")
            }
            (Format::Scan, _) | (_, b's' | b'p' | b'n') => What::Pointer("void *"),
            (_, b'd' | b'i' | b'u' | b'x' | b'X' | b'o') => What::Int(size),
            (_, b'c') => What::Int(4),
            (_, b'e' | b'E' | b'f' | b'F' | b'g' | b'G' | b'a' | b'A') => What::Real(8),
            _ => return None,
        };
        if kept {
            out.push(kind);
        }
        k += 1;
    }
    Some(out)
}

const LIST: &str = "
void *malloc(size_t)
void *calloc(size_t, size_t)
void *realloc(void *, size_t)
void free(void *)
void *memalign(size_t, size_t)
void *_aligned_malloc(size_t, size_t)
void _aligned_free(void *)
void *alloca(size_t)
void exit(int)
void _exit(int)
void abort(void)
int atexit(void *)
char *getenv(const char *)
int system(const char *)
int abs(int)
int atoi(const char *)
long atol(const char *)
long long atoll(const char *)
double atof(const char *)
double strtod(const char *, char **)
float strtof(const char *, char **)
long strtol(const char *, char **, int)
unsigned long strtoul(const char *, char **, int)
long long strtoll(const char *, char **, int)
unsigned long long strtoull(const char *, char **, int)
long __isoc23_strtol(const char *, char **, int)
unsigned long __isoc23_strtoul(const char *, char **, int)
long long __isoc23_strtoll(const char *, char **, int)
unsigned long long __isoc23_strtoull(const char *, char **, int)
int rand(void)
void srand(unsigned int)
void qsort(void *, size_t, size_t, void *)
void *bsearch(const void *, const void *, size_t, size_t, void *)
int mkstemp(char *)
char *tmpnam(char *)
void *memcpy(void *, const void *, size_t)
void *memmove(void *, const void *, size_t)
void *memset(void *, int, size_t)
int memcmp(const void *, const void *, size_t)
void *memchr(const void *, int, size_t)
size_t strlen(const char *)
size_t strnlen(const char *, size_t)
char *strcpy(char *, const char *)
char *strncpy(char *, const char *, size_t)
char *stpcpy(char *, const char *)
char *strcat(char *, const char *)
char *strncat(char *, const char *, size_t)
int strcmp(const char *, const char *)
int strncmp(const char *, const char *, size_t)
int strcoll(const char *, const char *)
int strcasecmp(const char *, const char *)
int strncasecmp(const char *, const char *, size_t)
int _stricmp(const char *, const char *)
int _strnicmp(const char *, const char *, size_t)
char *strchr(const char *, int)
char *strrchr(const char *, int)
char *strstr(const char *, const char *)
char *strpbrk(const char *, const char *)
char *strtok(char *, const char *)
size_t strspn(const char *, const char *)
size_t strcspn(const char *, const char *)
char *strdup(const char *)
char *_strdup(const char *)
char *__strdup(const char *)
char *strndup(const char *, size_t)
char *strerror(int)
int toupper(int)
int tolower(int)
int isalpha(int)
int isalnum(int)
int isdigit(int)
int isxdigit(int)
int isspace(int)
int isupper(int)
int islower(int)
int ispunct(int)
int iscntrl(int)
int isprint(int)
int isgraph(int)
const: int *__errno_location(void)
int *_errno(void)
const: const unsigned short **__ctype_b_loc(void)
const: const int **__ctype_tolower_loc(void)
const: const int **__ctype_toupper_loc(void)
void *fopen(const char *, const char *)
void *fopen64(const char *, const char *)
void *freopen(const char *, const char *, void *)
void *freopen64(const char *, const char *, void *)
void *fdopen(int, const char *)
void *_fdopen(int, const char *)
void *popen(const char *, const char *)
int pclose(void *)
void *tmpfile(void)
void *tmpfile64(void)
int fclose(void *)
int fflush(void *)
int feof(void *)
int ferror(void *)
void clearerr(void *)
int fileno(void *)
int _fileno(void *)
size_t fread(void *, size_t, size_t, void *)
size_t fwrite(const void *, size_t, size_t, void *)
int fseek(void *, long, int)
long ftell(void *)
int fgetc(void *)
int getc(void *)
int _IO_getc(void *)
int getchar(void)
int ungetc(int, void *)
int fputc(int, void *)
int putc(int, void *)
int _IO_putc(int, void *)
int putchar(int)
int puts(const char *)
int fputs(const char *, void *)
char *fgets(char *, int, void *)
void perror(const char *)
void rewind(void *)
int remove(const char *)
int rename(const char *, const char *)
int unlink(const char *)
int _unlink(const char *)
void setbuf(void *, char *)
int setvbuf(void *, char *, int, size_t)
int printf(const char *, ...)
int fprintf(void *, const char *, ...)
int sprintf(char *, const char *, ...)
int snprintf(char *, size_t, const char *, ...)
int _snprintf(char *, size_t, const char *, ...)
int scanf(const char *, ...)
int fscanf(void *, const char *, ...)
int sscanf(const char *, const char *, ...)
int __isoc99_scanf(const char *, ...)
int __isoc99_fscanf(void *, const char *, ...)
int __isoc99_sscanf(const char *, const char *, ...)
int __isoc23_scanf(const char *, ...)
int __isoc23_fscanf(void *, const char *, ...)
int __isoc23_sscanf(const char *, const char *, ...)
int __mingw_printf(const char *, ...)
int __mingw_fprintf(void *, const char *, ...)
int __mingw_sprintf(char *, const char *, ...)
int __mingw_snprintf(char *, size_t, const char *, ...)
int __mingw_sscanf(const char *, const char *, ...)
void *__acrt_iob_func(unsigned int)
void *__iob_func(void)
int access(const char *, int)
int _access(const char *, int)
int close(int)
int _close(int)
int isatty(int)
int _isatty(int)
int _setmode(int, int)
int setmode(int, int)
int open(const char *, int, ...)
int open64(const char *, int, ...)
int _open(const char *, int, ...)
unsigned int sleep(unsigned int)
int usleep(unsigned int)
int gettimeofday(void *, void *)
time_t time(void *)
long clock(void)
double difftime(time_t, time_t)
void *localtime(const void *)
void *gmtime(const void *)
time_t mktime(void *)
size_t strftime(char *, size_t, const char *, const void *)
char *setlocale(int, const char *)
void *localeconv(void)
void *signal(int, void *)
int raise(int)
int _setjmp(void *)
int setjmp(void *)
void longjmp(void *, int)
void _longjmp(void *, int)
int dlclose(void *)
void *dlopen(const char *, int)
void *dlsym(void *, const char *)
char *dlerror(void)
double sin(double)
double cos(double)
double tan(double)
double asin(double)
double acos(double)
double atan(double)
double atan2(double, double)
double sinh(double)
double cosh(double)
double tanh(double)
double exp(double)
double exp2(double)
double log(double)
double log2(double)
double log10(double)
double pow(double, double)
double sqrt(double)
double cbrt(double)
double hypot(double, double)
double floor(double)
double ceil(double)
double round(double)
double trunc(double)
double rint(double)
double fabs(double)
double fmod(double, double)
double frexp(double, int *)
double ldexp(double, int)
double modf(double, double *)
long lrint(double)
long lround(double)
float sinf(float)
float cosf(float)
float tanf(float)
float asinf(float)
float acosf(float)
float atanf(float)
float atan2f(float, float)
float expf(float)
float logf(float)
float log10f(float)
float powf(float, float)
float sqrtf(float)
float floorf(float)
float ceilf(float)
float roundf(float)
float fabsf(float)
float fmodf(float, float)
int __printf_chk(int, const char *, ...)
int __fprintf_chk(void *, int, const char *, ...)
int __sprintf_chk(char *, int, size_t, const char *, ...)
int __snprintf_chk(char *, size_t, int, size_t, const char *, ...)
void *__memcpy_chk(void *, const void *, size_t, size_t)
void *__memset_chk(void *, int, size_t, size_t)
char *__strcpy_chk(char *, const char *, size_t)
char *__strcat_chk(char *, const char *, size_t)
void __assert_fail(const char *, const char *, unsigned int, const char *)
void _assert(const char *, const char *, unsigned int)
void __stack_chk_fail(void)
";

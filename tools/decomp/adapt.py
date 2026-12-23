"""Turn a decompiler's C into one file per function that the original's compiler takes, declaring
what it says is undeclared, and score it.  python adapt.py <split> <kind> <source> <out> <entries file>"""
import json, os, re, subprocess, sys
import fastmatch as fm

PRE = '''#pragma warning(disable: 4000 4100 4700)
typedef signed char int8_t; typedef unsigned char uint8_t; typedef short int16_t; typedef unsigned short uint16_t;
typedef int int32_t; typedef unsigned int uint32_t; typedef __int64 int64_t; typedef unsigned __int64 uint64_t;
typedef float float32_t; typedef double float64_t; typedef unsigned int generic32_t; typedef unsigned short generic16_t; typedef unsigned char generic8_t;
#ifndef __cplusplus
typedef int bool;
#define true 1
#define false 0
#define EXT extern
#else
#define EXT extern "C"
#endif
#ifndef NULL
#define NULL 0
#endif
EXT void *memset(void *, int, unsigned int); EXT void *memcpy(void *, const void *, unsigned int); EXT unsigned int strlen(const char *);
#pragma intrinsic(memset, memcpy, strlen)
#define __asm_rep_stosd_memset(p, v, n) memset(p, v, (n) * 4)
#define __asm_rep_movsd_memcpy(p, q, n) memcpy(p, q, (n) * 4)
'''


REVNG = '''#define _PACKED
#define _SINGLETON
#define _CAN_CONTAIN_CODE
#define _SIZE(n)
#define _ABI(x) CONV_##x
#define CONV_Microsoft_x86_cdecl __cdecl
#define CONV_Microsoft_x86_stdcall __stdcall
#define CONV_Microsoft_x86_fastcall __fastcall
#define CONV_raw_x86
#define _ENUM_UNDERLYING(x)
#define _STACK
#define _STARTS_AT(n)
#define _REG(x)
typedef unsigned short WORD; typedef unsigned long DWORD; typedef unsigned char pointer_or_number8_t; typedef unsigned int pointer_or_number32_t; typedef unsigned int number32_t;
template <class T, class U> inline T bit_cast_(const U &u) { return *(T *)&u; }
#define bit_cast(T, v) bit_cast_<T>(v)
inline int llvm_smax_i32(int a, int b) { return a > b ? a : b; }
'''
GHIDRA = '''typedef unsigned char undefined, undefined1, byte, uchar; typedef unsigned short undefined2, ushort, word; typedef unsigned int undefined4, uint, dword; typedef unsigned __int64 undefined8, ulonglong; typedef __int64 longlong; typedef unsigned long ulong; typedef double float10; typedef void code; typedef int BOOL; typedef void *HANDLE; typedef char *LPCSTR, *LPSTR; typedef unsigned long DWORD; typedef struct { undefined4 a, b, c; } undefined12; typedef signed char sbyte;
'''
HERE = {}


def blocks(text, head):
    """{entry: text} of the functions whose first line `head` matches with the address"""
    out, lines, i = {}, text.splitlines(), 0
    while i < len(lines):
        m = head.search(lines[i])
        if m and not lines[i].rstrip().endswith(';'):
            j = i
            while j < len(lines) and not lines[j].startswith('}'):
                j += 1
            out[int(m.group(1), 16)] = '\n'.join(lines[i:j + 1])
            i = j
        i += 1
    return out


def load(kind, src, entries):
    if kind == 'ghidra':
        res = {}
        for e in entries:
            p = os.path.join(src, '%08x.c' % e)
            if os.path.exists(p):
                t = open(p, encoding='utf-8', errors='replace').read()
                t = re.sub(r'\b_?(?:DAT|PTR_\w+?|PTR)_([0-9a-f]{8})\b', r'DAT_\1', t)
                t = re.sub(r'\bs_\w*_([0-9a-f]{8})\b', r'DAT_\1', t)
                t = re.sub(r'\bFUN_([0-9a-f]{8})', r'sub_\1', t)
                # C has no __thiscall: the object in ecx and nothing in edx
                t = re.sub(r'__thiscall (\w+)\((\w[\w ]*\**\s*this)', r'__fastcall \1(\2,int edx_', t)
                t = re.sub(r'\bthis\b', 'this_', t)
                res[e] = GHIDRA + t
        return res
    if kind == 'angr':
        res = {}
        for e in entries:
            p = os.path.join(src, '%08x.c' % e)
            if os.path.exists(p):
                t = open(p).read()
                t = re.sub(r'^extern void (g_\w+);', r'extern char \1;', t, flags=re.M)
                t = re.sub(r'\bg_([0-9a-f]{8})\b', r'DAT_\1', t).replace('unsigned long long', 'unsigned __int64').replace('long long', '__int64')
                # arithmetic on void * counts bytes to angr
                t = re.sub(r'^(\s*)void\* (\w+);', r'\1char *\2;', t, flags=re.M)
                res[e] = t
        return res
    text = open(src, encoding='utf-8', errors='replace').read()
    if kind == 'retdec':
        found = blocks(text, re.compile(r'^\w[\w\s\*]*\bfunction_([0-9a-f]{8})\('))
        glob = dict(re.findall(r'^[^\n]*?\b(g\d+)\b[^\n;]*;\s*//\s*0x([0-9a-f]+)', text, re.M))
        out = {}
        for e, t in found.items():
            t = re.sub(r'\bfunction_([0-9a-f]{8})', r'sub_\1', t)
            t = re.sub(r'\b(g\d+)\b', lambda m: 'DAT_%08x' % int(glob[m.group(1)], 16) if m.group(1) in glob else m.group(1), t)
            out[e] = t
        return out
    if kind == 'revng':
        found = blocks(text, re.compile(r'\bfunction_0x([0-9a-fA-F]{8})_Code_x86\w*\('))
        types = open(os.path.join(os.path.dirname(os.path.abspath(src)), 'rv_types.h'), encoding='utf-8').read()
        name = lambda s: re.sub(r'function_0x([0-9a-fA-F]{8})_Code_x86', lambda m: 'sub_' + m.group(1).lower(), s)
        seg = lambda s: re.sub(r'&segment_(\d+)\b', r'(*segment_\1)', s)
        types = re.sub(r'^#include.*$', '', types, flags=re.M)
        open(os.path.join(HERE['out'], 'rv.h'), 'w').write('#pragma pack(1)\n' + REVNG + name(types))
        return {e: '#include "rv.h"\n' + name(t) for e, t in found.items()}
    raise SystemExit(kind)


def main():
    split, kind, src, out, ef = sys.argv[1:6]
    orig, cc = fm.Original(split), fm.Compiler(split)
    want = [int(x, 16) for x in open(ef).read().split()]
    out = os.path.abspath(out)
    os.makedirs(out, exist_ok=True)
    HERE['out'] = out
    cpp = ['/TP'] if kind in ('retdec', 'revng') else []
    fm.CPP = cpp
    text = {e: t for e, t in load(kind, src, want).items() if e in want}
    decl = {e: [] for e in text}
    for _ in range(12):
        path = {}
        for e, t in text.items():
            path[e] = os.path.join(out, '%08x.c' % e)
            open(path[e], 'w').write(PRE + '\n'.join(decl[e]) + '\n' + t + '\n')
        built = cc.compile(path.values(), out, cpp)
        more = False
        for e, t in text.items():
            for l in built[path[e]][1]:
                m = re.search(r"C2065: '(\w+)' : undeclared", l)
                if m and not any(re.search(r'\b%s\b' % m.group(1), d) for d in decl[e]):
                    n = m.group(1)
                    decl[e].append('extern int %s%s;' % ('*' if re.search(r'\*\s*%s\b|\b%s\s*\[' % (n, n), t) else '', n))
                    more = True
        if not more:
            break
    res = fm.score_all(orig, cc, path)
    json.dump({'%08x' % e: r for e, r in res.items()}, open(out + '.scores.json', 'w'))
    print(kind, 'drafts', len(text), json.dumps(fm.summary(orig, res, want)))
    why = {}
    for r in res.values():
        if isinstance(r, str):
            k = re.sub(r"'[^']*'", "'…'", (re.search(r'error [CD]\d+: .*', r) or [r])[0])[:80]
            why[k] = why.get(k, 0) + 1
    print('  ', sorted(why.items(), key=lambda x: -x[1])[:6])


if __name__ == '__main__':
    main()

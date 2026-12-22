"""Score C against one function of the original at a time: compile it, and compare its instructions
with the original's, without building the program. Places the linker fills in are compared by what
they refer to: a name carrying an address (`DAT_10017360`, `sub_10001000`) by that address, a string
or a constant by its content, any other name by being the same place each time.

    python fastmatch.py <split folder> <folder of <entry>.c> [entry ...]
"""
import bisect, concurrent.futures as cf, difflib, json, os, re, struct, subprocess, sys, tempfile
import capstone

MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
MD.detail = True
CPP = []
u16 = lambda b, o: struct.unpack_from('<H', b, o)[0]
u32 = lambda b, o: struct.unpack_from('<I', b, o)[0]


class Original:
    """A PE and the functions its split lists."""

    def __init__(self, folder):
        self.folder = folder
        self.data = b = open(os.path.join(folder, 'original.bin'), 'rb').read()
        pe = u32(b, 0x3C)
        n, opt = u16(b, pe + 6), pe + 24
        self.base = u32(b, opt + 28)
        self.sections = []
        for i in range(n):
            o = opt + u16(b, pe + 20) + 40 * i
            vs, va, rs, ro = struct.unpack_from('<IIII', b, o + 8)
            self.sections.append((self.base + va, max(vs, rs), ro, rs))
        self.relocs = set()
        va, size = u32(b, opt + 96 + 40), u32(b, opt + 96 + 44)
        p = self.offset(self.base + va) if va else None
        end = p + size if p is not None else 0
        while p is not None and p < end and u32(b, p + 4):
            page, length = u32(b, p), u32(b, p + 4)
            for q in range(p + 8, p + length, 2):
                e = u16(b, q)
                if e >> 12 == 3:
                    self.relocs.add(self.base + page + (e & 0xFFF))
            p += length
        m = json.load(open(os.path.join(folder, 'reasm.json')))
        self.functions = {f['entry']: f['end'] for f in m['functions']}
        self.insns = {f['entry']: f['insns'] for f in m['functions']}
        self.cache = {}

    def offset(self, va):
        for s, size, ro, rs in self.sections:
            if s <= va < s + size and va - s < rs:
                return ro + va - s
        return None

    def read(self, va, n):
        o = self.offset(va)
        return None if o is None else self.data[o:o + n]

    def cstring(self, va):
        o = self.offset(va)
        return None if o is None else self.data[o:self.data.index(b'\0', o)]

    def code(self, entry):
        """[(masked bytes, mnemonic, [(kind, target)])] of the function at entry"""
        if entry not in self.cache:
            end = self.functions[entry]
            code = self.read(entry, end - entry)
            self.cache[entry] = split(code, entry, lambda at: ('abs', u32(code, at - entry)) if at in self.relocs else None, entry, end)
        return self.cache[entry]


def split(code, start, ref, lo, hi):
    """Decode; each field `ref` names is masked and its target given; so is a call or jump out."""
    out = []
    for i in MD.disasm(code, start):
        raw, refs = bytearray(i.bytes), []
        for at in range(len(raw) - 3):
            r = ref(i.address + at)
            if r:
                raw[at:at + 4] = b'\0\0\0\0'
                t = r[1]
                refs.append(('in', t - lo) if r[0] == 'abs' and lo < t < hi else r)
        # a direct call or a jump to elsewhere
        if not refs and i.bytes[0] in (0xE8, 0xE9) and i.size == 5:
            t = i.operands[0].imm & 0xFFFFFFFF
            if not lo <= t < hi:
                raw[1:5] = b'\0\0\0\0'
                refs.append(('abs', t))
        branch = bool(refs) is False and i.mnemonic.startswith('j')
        out.append((bytes(raw), i.mnemonic, tuple(refs), i.mnemonic if branch else None, i.address - start, '%s %s' % (i.mnemonic, i.op_str)))
    # padding after the last instruction isn't the function's
    while out and out[-1][1] in ('nop', 'int3'):
        out.pop()
    return out


class Object:
    """A COFF object: its functions' code and what their relocations name."""

    def __init__(self, path):
        self.b = b = open(path, 'rb').read()
        n, symptr, nsym = u16(b, 2), u32(b, 8), u32(b, 12)
        strs = symptr + 18 * nsym
        name = lambda o: b[o:o + 8].rstrip(b'\0').decode('latin1') if u32(b, o) else b[strs + u32(b, o + 4):b.index(b'\0', strs + u32(b, o + 4))].decode('latin1')
        self.secs = []
        for i in range(n):
            o = 20 + 40 * i
            size, raw, rel = struct.unpack_from('<III', b, o + 16)
            nrel, flags = u16(b, o + 32), u32(b, o + 36)
            self.secs.append(dict(size=size, raw=raw, rel=rel, nrel=nrel, code=bool(flags & 0x20)))
        self.syms, i = {}, 0
        while i < nsym:
            o = symptr + 18 * i
            self.syms[i] = (name(o), u32(b, o + 8), struct.unpack_from('<h', b, o + 12)[0], u16(b, o + 14))
            i += 1 + b[o + 17]

    def functions(self):
        out = {}
        for n, v, s, t in self.syms.values():
            if s > 0 and self.secs[s - 1]['code'] and t == 0x20:
                out[n] = (s - 1, v)
        return out

    def code(self, fn):
        s, start = self.functions()[fn]
        sec = self.secs[s]
        ends = [v for n, (q, v) in self.functions().items() if q == s and v > start]
        end = min(ends, default=sec['size'])
        code = self.b[sec['raw'] + start:sec['raw'] + end]
        rels = {}
        for i in range(sec['nrel']):
            o = sec['rel'] + 10 * i
            at, sym, ty = u32(self.b, o), u32(self.b, o + 4), u16(self.b, o + 8)
            if start <= at < end:
                n, v, q, _ = self.syms[sym]
                add = u32(code, at - start)
                if ty == 6 and q == s + 1 and start <= v + add < end:
                    rels[at - start] = ('in', v + add - start)
                else:
                    rels[at - start] = ('sym', n, add if ty == 6 else 0, self.content(q, v + add) if q > 0 and not self.secs[q - 1]['code'] else None)
        return split(code, 0, lambda at: rels.get(at), -1, -1)

    def content(self, q, at):
        sec = self.secs[q - 1]
        return self.b[sec['raw'] + at:sec['raw'] + sec['size']] if sec['raw'] else None


CARRIES = re.compile(r'(?:^|_)(1?[0-9a-f]{7,8}|[0-9a-f]{6,8})$')


def address_in(name, base):
    name = re.sub(r'^\?(\w+)@@.*', r'\1', name)
    n = re.sub(r'^__imp__?|^_|^@|@\d+$', '', name)
    m = re.search(r'(?:sub|FUN|DAT|A|L|LAB|PTR|UNK|fn|g|Ram)_?([0-9a-f]{6,8})$', n)
    return int(m.group(1), 16) if m else None


def same(o, r, orig, places):
    """Whether an original's reference and a rebuilt one are to the same thing."""
    if o[0] == 'in' or r[0] == 'in':
        return o == r
    if r[0] == 'abs':
        return False
    _, name, add, content = r
    at = address_in(name, orig.base)
    if at is not None:
        return (at + add) & 0xFFFFFFFF == o[1]
    if content is not None and (name.startswith(('$SG', '??_C', '__real', '$T')) or name.startswith('$')):
        n = 8 if '@8@' in name or name.startswith('__real@') and len(name) > 20 else 4 if name.startswith('__real@') else content.index(b'\0') + 1 if b'\0' in content else len(content)
        return orig.read(o[1], n) == content[:n]
    return places.setdefault((name, 'f'), o[1] - add) == o[1] - add


def compare(orig, entry, code):
    """(matched, out of, exact, first difference)"""
    o = orig.code(entry)
    places = {}
    # Exact: every byte and every reference.
    exact, first = len(o) == len(code), None
    for k in range(min(len(o), len(code))):
        a, b = o[k], code[k]
        if a[0] != b[0] or len(a[2]) != len(b[2]) or not all(same(x, y, orig, places) for x, y in zip(a[2], b[2])):
            exact, first = False, (k, a[5], b[5])
            break
    if exact:
        return len(o), len(o), True, None
    # Else how much is alike: branches by their kind, references by there being one.
    key = lambda i: i[3] or i[0]
    sm = difflib.SequenceMatcher(None, [key(i) for i in o], [key(i) for i in code], autojunk=False)
    return sum(x.size for x in sm.get_matching_blocks()), max(len(o), len(code)), False, first or (min(len(o), len(code)), '', '')


class Compiler:
    def __init__(self, folder):
        folder = os.path.abspath(folder)
        h = json.load(open(os.path.join(folder, 'hybrid.json')))
        self.cl = h['compiler']['program']
        self.flags = h['flags']
        root = os.path.dirname(os.path.dirname(self.cl))
        inc = [os.path.join(root, d) for d in ('include', r'DirectX81\include', r'PlatformSDK\include', r'atlmfc\include')] + [os.path.join(folder, 'include')]
        self.env = dict(os.environ, INCLUDE=';'.join(p for p in inc if os.path.isdir(p)), PATH=os.path.dirname(self.cl) + ';' + os.environ['PATH'])

    def compile(self, sources, out, extra=()):
        """Objects for each source path: {source: (object or None, messages)}"""
        res = {}

        def go(chunk):
            r = subprocess.run([self.cl, '/nologo', '/c', '/w', *self.flags, *extra, '/Fo' + out + '\\', *chunk], env=self.env, capture_output=True, cwd=out)
            text = r.stdout.decode('latin1')
            for s in chunk:
                obj = os.path.join(out, os.path.splitext(os.path.basename(s))[0] + '.obj')
                stem = os.path.basename(s)
                errs = [l for l in text.splitlines() if stem in l and ('error' in l or 'fatal' in l)]
                res[s] = (obj if os.path.exists(obj) and not errs else None, errs)

        sources = list(sources)
        size = max(1, min(40, (len(sources) + 11) // 12))
        with cf.ThreadPoolExecutor(12) as ex:
            list(ex.map(go, [sources[i:i + size] for i in range(0, len(sources), size)]))
        return res


def pick(obj, entry):
    """The object's function that stands for entry: the one carrying its address, else the only one"""
    fs = obj.functions()
    named = [n for n in fs if address_in(n, 0) == entry or n.startswith('?sub_%08x@@' % entry)]
    return named[0] if named else next(iter(fs)) if len(fs) == 1 else None


def score_all(orig, cc, sources):
    """{entry: result} for {entry: source path}; a result is (matched, out of, exact, first) or a str why not"""
    out = tempfile.mkdtemp(prefix='fm')
    built = cc.compile(sources.values(), out, CPP)
    res = {}
    for e, s in sources.items():
        obj, errs = built[s]
        if not obj:
            res[e] = (errs or ['no object'])[0]
            continue
        try:
            o = Object(obj)
            fn = pick(o, e)
            res[e] = compare(orig, e, o.code(fn)) if fn else 'no function for it: %s' % list(o.functions())
        except Exception as x:
            res[e] = 'unread: %r' % x
    return res


def summary(orig, res, entries):
    size = {e: orig.insns[e] for e in entries}
    ok = {e: r for e, r in res.items() if not isinstance(r, str)}
    ex = [e for e, r in ok.items() if r[2]]
    total = sum(size.values())
    return dict(functions=len(entries), compiled=len(ok), exact=len(ex), exact_pct=round(100 * len(ex) / len(entries), 1), code=total,
                exact_code_pct=round(100 * sum(size[e] for e in ex) / total, 1), matched_pct=round(100 * sum(size[e] * r[0] / r[1] for e, r in ok.items()) / total, 1),
                exact_sizes=sorted((size[e] for e in ex), reverse=True))


if __name__ == '__main__':
    orig, cc = Original(sys.argv[1]), Compiler(sys.argv[1])
    d = os.path.abspath(sys.argv[2])
    want = sys.argv[3:]
    if len(want) == 1 and os.path.isfile(want[0]):
        want = open(want[0]).read().split()
    want = [int(x, 16) for x in want] or [int(f[:-2], 16) for f in os.listdir(d) if f.endswith('.c')]
    src = {e: os.path.join(d, '%08x.c' % e) for e in want if os.path.exists(os.path.join(d, '%08x.c' % e))}
    res = score_all(orig, cc, src)
    json.dump({'%08x' % e: r for e, r in res.items()}, open(d.rstrip('\\/') + '.scores.json', 'w'))
    print(json.dumps(summary(orig, res, want)))

"""What each function of a split takes and where: registers read before they are written, stack
arguments read, and what it pops, followed through the functions it calls until nothing changes.

    python conventions.py <split folder> <out.json>
"""
import json, sys
import capstone
from capstone import x86
import fastmatch as fm

REG = {}
for full, parts in {'eax': 'eax ax al ah', 'ebx': 'ebx bx bl bh', 'ecx': 'ecx cx cl ch', 'edx': 'edx dx dl dh', 'esi': 'esi si', 'edi': 'edi di', 'ebp': 'ebp bp', 'esp': 'esp sp'}.items():
    for p in parts.split():
        REG[p] = full


class Function:
    def __init__(s, orig, entry):
        s.entry, end = entry, orig.functions[entry]
        s.insns = [i for i in fm.MD.disasm(orig.read(entry, end - entry), entry)]
        s.at = {i.address: k for k, i in enumerate(s.insns)}
        s.pops = next((i.operands[0].imm if i.operands else 0 for i in s.insns if i.mnemonic == 'ret'), None)
        s.regs, s.stack, s.calls, s.returns = set(), 0, {}, False

    def succ(s, k):
        i = s.insns[k]
        if i.mnemonic.startswith('ret') or i.mnemonic in ('int3', 'hlt'):
            return []
        if i.mnemonic == 'jmp':
            t = i.operands[0]
            return [s.at[t.imm]] if t.type == x86.X86_OP_IMM and t.imm in s.at else []
        out = [k + 1] if k + 1 < len(s.insns) else []
        if i.mnemonic.startswith('j') and i.operands[0].type == x86.X86_OP_IMM and i.operands[0].imm in s.at:
            out.append(s.at[i.operands[0].imm])
        return out


def tail(f, i):
    """A jump out to another function"""
    t = i.operands[0] if i.operands else None
    return t.imm if i.mnemonic == 'jmp' and t.type == x86.X86_OP_IMM and t.imm not in f.at else None


def analyse(orig, f, known):
    """Registers live into f and the stack arguments it reads, taking callees as `known` has them."""
    live_in, args = set(), 0
    # (instruction, registers written so far, bytes below the entry's esp, ebp as a frame)
    seen, work = {}, [(0, frozenset(), 0, None)]
    while work:
        k, done, depth, frame = work.pop()
        if k >= len(f.insns) or (k in seen and done >= seen[k]):
            continue
        done = done & seen[k] if k in seen else done
        seen[k] = done
        i = f.insns[k]
        m, ops = i.mnemonic, i.operands
        reads, writes = (set(REG.get(i.reg_name(r)) for r in rs) for rs in i.regs_access())
        # xor r, r and sbb-free idioms write without reading; push ecx makes room for a local
        same = len(ops) == 2 and ops[0].type == ops[1].type == x86.X86_OP_REG and ops[0].reg == ops[1].reg
        if m in ('xor', 'sub') and same:
            reads -= {REG.get(i.reg_name(ops[0].reg))}
        spare = m == 'push' and ops[0].type == x86.X86_OP_REG and REG.get(i.reg_name(ops[0].reg)) == 'ecx' and k < 4
        t = ops[0].imm if m == 'call' and ops[0].type == x86.X86_OP_IMM else tail(f, i)
        if t is not None:
            reads |= known.get(t, (set(),))[0]
        if not spare:
            live_in |= {r for r in ('ecx', 'edx') if r in reads and r not in done}
        for o in ops:
            if o.type == x86.X86_OP_MEM:
                b = i.reg_name(o.mem.base) if o.mem.base else None
                off = o.mem.disp - depth if b == 'esp' else o.mem.disp - frame if b == 'ebp' and frame is not None else None
                if off is not None and 4 <= off < 0x100 and m != 'lea':
                    args = max(args, off // 4)
                elif off is not None and 4 <= off < 0x100:
                    args = max(args, off // 4)
        done = done | {r for r in writes if r}
        if m == 'push': depth += 4
        elif m == 'pop': depth -= 4
        elif m == 'sub' and i.reg_name(ops[0].reg) == 'esp' and ops[1].type == x86.X86_OP_IMM: depth += ops[1].imm
        elif m == 'add' and ops[0].type == x86.X86_OP_REG and i.reg_name(ops[0].reg) == 'esp' and ops[1].type == x86.X86_OP_IMM: depth -= ops[1].imm
        elif m == 'mov' and i.op_str == 'ebp, esp': frame = depth
        elif m == 'mov' and i.op_str == 'esp, ebp' and frame is not None: depth = frame
        elif m == 'leave' and frame is not None: depth = frame - 4
        elif m == 'call':
            done = done | {'eax', 'ecx', 'edx'}
            if t in known: depth -= known[t][2] or 0
            else:
                # through a pointer: what was pushed since the last call, unless it is taken off after
                n, q = 0, k - 1
                while q >= 0 and f.insns[q].mnemonic != 'call' and not f.insns[q].mnemonic.startswith('j'):
                    n += f.insns[q].mnemonic == 'push'
                    q -= 1
                after = f.insns[k + 1:k + 6]
                if not any(a.mnemonic == 'add' and a.op_str.startswith('esp') for a in after):
                    depth -= 4 * n
        for q in f.succ(k):
            work.append((q, done, depth, frame))
    return live_in, args, f.pops


def conventions(orig):
    fs = {e: Function(orig, e) for e in orig.functions}
    known = {}
    for _ in range(12):
        new = {e: analyse(orig, f, known) for e, f in fs.items()}
        if new == known:
            break
        known = new
    out = {}
    for e, (regs, args, pops) in known.items():
        stack = pops // 4 if pops else args
        if 'edx' in regs or ('ecx' in regs and not pops and not stack):
            conv = '__fastcall'
        elif 'ecx' in regs:
            conv = '__thiscall' if pops or stack else '__fastcall'
        else:
            conv = '__stdcall' if pops else '__cdecl'
        out[e] = dict(conv=conv, regs=[r for r in ('ecx', 'edx') if r in regs], stack=stack, pops=pops or 0)
    # How many arguments the callers of a function that leaves them on the stack push
    calls = {}
    for f in fs.values():
        pushed, waiting = 0, []
        for i in f.insns:
            if i.mnemonic == 'push':
                pushed += 1
            elif i.mnemonic == 'call':
                if i.operands[0].type == x86.X86_OP_IMM:
                    calls.setdefault(i.operands[0].imm, set()).add(pushed)
                pushed = 0
            elif i.mnemonic.startswith('j'):
                pushed = 0
    for e, r in out.items():
        n = calls.get(e, set())
        r['varargs'] = r['conv'] == '__cdecl' and len(n) >= 3 and max(n) > min(n) + 1 and r['stack'] >= 1 and address_of_argument(fs[e])
    return out


def address_of_argument(f):
    """Whether f takes the address of an argument, as va_start does"""
    depth = 0
    for i in f.insns:
        if i.mnemonic == 'push': depth += 4
        elif i.mnemonic == 'sub' and i.op_str.startswith('esp, ') and i.operands[1].type == x86.X86_OP_IMM: depth += i.operands[1].imm
        elif i.mnemonic == 'lea' and i.operands[1].mem.base and i.reg_name(i.operands[1].mem.base) == 'esp' and i.operands[1].mem.disp - depth >= 8: return True
        elif i.mnemonic == 'lea' and i.operands[1].mem.base and i.reg_name(i.operands[1].mem.base) == 'ebp' and i.operands[1].mem.disp >= 0xC: return True
        elif i.mnemonic == 'call': return False
    return False


if __name__ == '__main__':
    c = conventions(fm.Original(sys.argv[1]))
    json.dump({'%08x' % e: v for e, v in c.items()}, open(sys.argv[2], 'w'), indent=0)
    from collections import Counter
    print(Counter((v['conv'], v['varargs']) for v in c.values()))

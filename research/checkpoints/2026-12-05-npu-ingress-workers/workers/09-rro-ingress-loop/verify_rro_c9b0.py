#!/usr/bin/env python3
"""Offline RV32IC code/trace checks for the original MT7996 c9b0 producer."""
import argparse
from collections import Counter
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path

BASE, MASK = 0x84000000, 0xffffffff
ENTRY, CUT, LAP = 0x8400c9b0, 0x8400c9fe, 0x8400ca72
PRINTF, ALLOC = 0x840048f4, 0x8400bb9c
ORIGINAL = 'e743d1b59a9ca6d043e38ff71075e8d28702a104b94abb17a4035514efda4643'
SELECTED = '3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b'
MANIFEST = '52d0b81ef8709eec0b7b8990a659ae3c6e0495661ed256e3e5ea199e2daf1f54'
HOOK, COLD_GATE = 0x8400e37a, 0x84047000  # s8, not an xref to c9b0
FLAGS = (0x3e901f44, 0x3e903954, 0x3e902ce8, 0x3e9046ec)
FLAG_LOADS = dict(zip(range(0x8400c9ee, CUT, 4), FLAGS))
HELPERS = (0x8400bfba, 0x8400c0a8, 0x8400c196)
HELPER_ENDS = (*HELPERS[1:], 0x8400c284)
WORKER_END = 0x8400cb0e
RING_CALLS = {0x8400ca88 + 0x30*n: h for n, h in enumerate(HELPERS)}
BRANCHES = {'beq', 'bne', 'blt', 'bge', 'bltu', 'bgeu'}
DESC = (0x8400c032, 0x8400c03c, 0x8400c03e, 0x8400c040, 0x8400c04a)
DOORBELL = 0x8400c08a


class VerifyError(ValueError):
    pass


def need(ok, why):
    if not ok:
        raise VerifyError(why)


def sx(x, n):
    return (x ^ (1 << (n-1))) - (1 << (n-1))


def u32(x):
    return x & MASK


def bits(w, lo, n=1):
    return (w >> lo) & ((1 << n)-1)


@dataclass(frozen=True)
class Insn:
    pc: int
    size: int
    op: str
    d: int = 0
    a: int = 0
    b: int = 0
    imm: int = 0
    width: int = 0

    @property
    def end(self):
        return self.pc + self.size

    @property
    def target(self):
        return u32(self.pc + self.imm)

    @property
    def form(self):
        return self.op, self.d, self.a, self.b, self.imm, self.width


def word(code, pc, n, base=BASE):
    off = pc - base
    need(pc % 2 == 0 and 0 <= off <= len(code)-n, f'outside code: {pc:#x}+{n}')
    return int.from_bytes(code[off:off+n], 'little')


def decode(code, pc, base=BASE):
    """Decode the used RV32 subset, including compressed control immediates."""
    h = word(code, pc, 2, base)
    q = h & 3
    if q != 3:
        def c(op, d=0, a=0, b=0, imm=0, width=0):
            return Insn(pc, 2, op, d, a, b, imm, width)

        f, rd, rs = h >> 13, bits(h, 7, 5), bits(h, 2, 5)
        a, b = 8 + bits(h, 7, 3), 8 + bits(h, 2, 3)
        hi = bits(h, 12)
        ci = sx((hi << 5) | rs, 6)
        if q == 0:
            if f == 0:
                n = bits(h, 7, 4)*64 + bits(h, 11, 2)*16 + bits(h, 5)*8 + bits(h, 6)*4
                need(n != 0, f'reserved c.addi4spn at {pc:#x}')
                return c('addi', b, 2, imm=n)
            n = bits(h, 10, 3)*8 + bits(h, 6)*4 + bits(h, 5)*64
            if f == 2:
                return c('ld', b, a, imm=n, width=4)
            if f == 6:
                return c('st', a=a, b=b, imm=n, width=4)
        elif q == 1:
            if f in (1, 5):  # CJ: imm[11|4|9:8|10|6|7|3:1|5]
                n = (hi << 11) | (bits(h, 11) << 4) | (bits(h, 9, 2) << 8)
                n |= (bits(h, 8) << 10) | (bits(h, 7) << 6) | (bits(h, 6) << 7)
                n |= (bits(h, 3, 3) << 1) | (bits(h, 2) << 5)
                return c('jal', int(f == 1), imm=sx(n, 12))
            if f in (6, 7):  # CB: imm[8|4:3|7:6|2:1|5]
                n = (hi << 8) | (bits(h, 10, 2) << 3) | (bits(h, 5, 2) << 6)
                n |= (bits(h, 3, 2) << 1) | (bits(h, 2) << 5)
                return c('beq' if f == 6 else 'bne', a=a, imm=sx(n, 9))
            if f == 0:
                return c('addi', rd, rd, imm=ci)
            if f == 2:
                return c('addi', rd, imm=ci)
            if f == 3:
                need(ci != 0 and rd != 0, f'reserved compressed immediate at {pc:#x}')
                if rd == 2:
                    n = hi*512 + bits(h, 6)*16 + bits(h, 5)*64 + bits(h, 3, 2)*128 + bits(h, 2)*32
                    return c('addi', 2, 2, imm=sx(n, 10))
                return c('lui', rd, imm=ci << 12)
            if f == 4:
                sub = bits(h, 10, 2)
                if sub < 2 and not hi:
                    return c(('srli', 'srai')[sub], a, a, imm=rs)
                if sub == 2:
                    return c('andi', a, a, imm=ci)
                if sub == 3 and not hi:
                    return c(('sub', 'xor', 'or', 'and')[bits(h, 5, 2)], a, a, b)
        elif q == 2:
            if f == 0 and not hi:
                return c('slli', rd, rd, imm=rs)
            if f == 2 and rd != 0:
                n = hi*32 + bits(h, 4, 3)*4 + bits(h, 2, 2)*64
                return c('ld', rd, 2, imm=n, width=4)
            if f == 4 and rd != 0:
                if rs == 0:
                    return c('jalr', hi, rd)
                return c('add', rd, rd if hi else 0, rs)
            if f == 6:
                return c('st', a=2, b=rs, imm=bits(h, 9, 4)*4 + bits(h, 7, 2)*64, width=4)
        raise VerifyError(f'unsupported RV32C at {pc:#x}: {h:04x}')

    need((h & 0x1f) != 0x1f, f'long instruction at {pc:#x}')
    w = word(code, pc, 4, base)
    op, d, f, a, b = w & 0x7f, bits(w, 7, 5), bits(w, 12, 3), bits(w, 15, 5), bits(w, 20, 5)
    imm = sx(w >> 20, 12)

    def i(name, d=0, a=0, b=0, imm=0, width=0):
        return Insn(pc, 4, name, d, a, b, imm, width)

    if op == 0x63 and f in (0, 1, 4, 5, 6, 7):
        n = bits(w, 31)*4096 + bits(w, 7)*2048 + bits(w, 25, 6)*32 + bits(w, 8, 4)*2
        return i(('beq', 'bne', '', '', 'blt', 'bge', 'bltu', 'bgeu')[f], a=a, b=b, imm=sx(n, 13))
    if op == 0x6f:
        n = bits(w, 31)*1048576 + bits(w, 12, 8)*4096 + bits(w, 20)*2048 + bits(w, 21, 10)*2
        return i('jal', d, imm=sx(n, 21))
    if op == 0x67 and f == 0:
        return i('jalr', d, a, imm=imm)
    if op in (0x37, 0x17):
        return i('lui' if op == 0x37 else 'auipc', d, imm=sx(w & 0xfffff000, 32))
    if op == 0x03 and f in (2, 4):  # lw and lbu
        return i('ld', d, a, imm=imm, width=4 if f == 2 else 1)
    if op == 0x23 and f in (0, 1, 2):
        return i('st', a=a, b=b, imm=sx(bits(w, 25, 7)*32 + d, 12), width=1 << f)
    if op == 0x13:
        if f in (0, 7):
            return i('addi' if f == 0 else 'andi', d, a, imm=imm)
        if f in (1, 5) and (w >> 25 == 0 or (f == 5 and w >> 25 == 0x20)):
            return i('slli' if f == 1 else 'srai' if w >> 25 else 'srli', d, a, imm=b)
    raise VerifyError(f'unsupported RV32 instruction at {pc:#x}: {w:08x}')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def check_pin(code, pin):
    need(sha(code) == pin, f'CODE SHA-256 mismatch (expected {pin})')
    if pin == ORIGINAL:
        need(len(code) == 122336, 'original CODE length mismatch')


def interval(code, lo, hi):
    out, pc = {}, lo
    while pc < hi:
        ins = decode(code, pc)
        out[pc] = ins
        pc = ins.end
    need(pc == hi, f'interval ends inside instruction at {hi:#x}')
    return out


def reachable(g, root, omit=None):
    seen, todo = set(), [root]
    while todo:
        a = todo.pop()
        if a not in seen:
            seen.add(a)
            todo.extend(b for b in g[a] if (a, b) != omit)
    return seen


def branch(op, a, b):
    if op == 'beq':
        return a == b
    if op == 'bne':
        return a != b
    if op == 'blt':
        return sx(a, 32) < sx(b, 32)
    if op == 'bge':
        return sx(a, 32) >= sx(b, 32)
    if op == 'bltu':
        return a < b
    if op == 'bgeu':
        return a >= b
    raise VerifyError('not a conditional branch')


def shape(insns, pc, op, d=0, a=0, b=0, imm=0, width=0, size=None):
    ins = insns.get(pc)
    need(ins is not None and ins.form == (op, d, a, b, imm, width)
         and (size is None or ins.size == size), f'unexpected instruction at {pc:#x}')
    return ins


def addr_pair(insns, pc, reg):
    ins = insns.get(pc)
    need(ins is not None and (ins.op, ins.d, ins.size) == ('auipc', reg, 4), f'AUIPC at {pc:#x}')
    add = insns.get(ins.end)
    need(add is not None and (add.op, add.d, add.a, add.size) == ('addi', reg, reg, 4), f'ADDI after {pc:#x}')
    return u32(pc + ins.imm + add.imm)


class Program:
    """Local CFGs. Calls have explicit targets and a matched-return summary edge."""
    def __init__(self, original):
        self.worker = interval(original, ENTRY, WORKER_END)
        self.helper = {h: interval(original, h, end) for h, end in zip(HELPERS, HELPER_ENDS)}
        self.insns = dict(self.worker)
        self.cfg = {}
        for part in self.helper.values():
            self.insns.update(part)
        self.calls = {0x8400ca38: PRINTF, **RING_CALLS, **{h+12: ALLOC for h in HELPERS}}
        for root, part in ((ENTRY, self.worker), *self.helper.items()):
            g = {}
            for pc, ins in part.items():
                if pc in self.calls:
                    size = 4 if root == ENTRY else 2
                    need(ins.op == 'jal' and ins.d == 1 and ins.target == self.calls[pc]
                         and ins.size == size, f'wrong call/link at {pc:#x}')
                    succ = (ins.end,)
                elif root != ENTRY and pc == root+0xe2:
                    shape(part, pc, 'jalr', a=1, size=2)
                    succ = ()
                elif ins.op in BRANCHES:
                    succ = (ins.target, ins.end)
                    need(ins.target != ins.end, f'degenerate branch at {pc:#x}')
                elif ins.op == 'jal' and ins.d == 0:
                    succ = (ins.target,)
                else:
                    need(ins.op not in ('jal', 'jalr'), f'unreviewed transfer at {pc:#x}')
                    succ = (ins.end,)
                need(all(dest in part for dest in succ), f'edge escapes local CFG at {pc:#x}')
                g[pc] = succ
            need(reachable(g, root) == part.keys(), f'not all listed instructions reachable at {root:#x}')
            need([p for p in g if not g[p]] == ([] if root == ENTRY else [root+0xe2]),
                 f'wrong return structure at {root:#x}')
            self.cfg.update(g)
        self.prove_worker()

    def prove_worker(self):
        w = self.worker
        self.post = reachable(self.cfg, CUT)
        self.repeat = reachable(self.cfg, LAP)
        need(not self.post.intersection(range(ENTRY, CUT)), 'post-admission edge re-enters startup')
        need(self.repeat == {pc for pc in w if pc >= LAP} and self.repeat <= self.post, 'lap closure mismatch')
        self.gates = []
        for n, (ld, addr) in enumerate(FLAG_LOADS.items()):
            reg = (14, 13, 11, 12)[n]
            need(addr_pair(w, 0x8400c9ce + 8*n, reg) == addr, 'flag address mismatch')
            ins = shape(w, ld, 'ld', 15, reg, width=4, size=2)
            br = shape(w, ins.end, 'beq', a=15, imm=0x8400c9ee-ins.end, size=2)
            need([p for p in w if br.pc in self.cfg[p]] == [ld], 'flag load can be skipped')
            need(self.post.isdisjoint(reachable(self.cfg, ENTRY, (br.pc, br.end))), 'admission bypass in CFG')
            self.gates.append({'load': ld, 'address': addr, 'branch': br.pc, 'zero': br.target, 'nonzero': br.end})
        reverse = {p: [] for p in self.repeat}
        for src in self.repeat:
            for dst in self.cfg[src]:
                reverse[dst].append(src)
        need(reachable(reverse, LAP) == self.repeat, 'lap not one strongly connected region')
        shape(w, 0x8400cb0c, 'jal', imm=LAP-0x8400cb0c, size=2)

        shape(w, 0x8400ca36, 'lui', 9, imm=0x2000, size=2)
        shape(w, 0x8400ca6c, 'addi', 9, 9, imm=0x400, size=4)
        shape(w, 0x8400ca70, 'lui', 18, imm=0xc000, size=2)
        self.rings = []
        for k, helper in enumerate(HELPERS):
            p, setup = LAP+0x30*k, 0x8400ca3c+0x10*k
            ix, ptr = (24-2*k, 23-2*k)
            addr, mmio_ptr = addr_pair(w, setup, ix), addr_pair(w, setup+8, ptr)
            need((addr, mmio_ptr) == ((0x3e904580, 0x3e90395c), (0x3e902ac8, 0x3e902a80),
                                      (0x3e904598, 0x3e904630))[k], 'ring globals mismatch')
            shape(w, p, 'ld', 15, ix, width=4, size=4)
            shape(w, p+4, 'ld', 14, ptr, width=4, size=4)
            shape(w, p+8, 'add', 8, 0, 9, size=2)
            shape(w, p+0xa, 'st', a=2, b=15, imm=8, width=4, size=2)
            shape(w, p+0xc, 'ld', 25, 14, imm=12, width=4, size=4)
            shape(w, p+0x10, 'jal', imm=0x10, size=2)
            shape(w, p+0x12, 'addi', 8, 8, imm=-1, size=2)
            shape(w, p+0x14, 'slli', 8, 8, imm=16, size=2)
            shape(w, p+0x1a, 'srli', 8, 8, imm=16, size=2)
            shape(w, p+0x1c, 'ld', 15, 2, imm=8, width=4, size=2)
            shape(w, p+0x1e, 'beq', a=8, imm=0xa, size=2)
            shape(w, p+0x20, 'addi', 11, 2, imm=8, size=2)
            shape(w, p+0x22, 'add', 10, 0, 25, size=2)
            shape(w, p+0x24, 'bne', a=25, b=15, imm=-0x12, size=4)
            hi, st = w[p+0x28], w[p+0x2c]
            need((hi.op, hi.d, st.op, st.a, st.b, st.width) == ('auipc', 14, 'st', 14, 15, 4)
                 and u32(hi.pc+hi.imm+st.imm) == addr, 'ring cursor writeback mismatch')
            self.rings.append({'head': p, 'cursor': addr, 'mmio_pointer': mmio_ptr, 'index_read_offset': 12,
                               'helper': helper, 'call': p+0x16, 'link': p+0x1a,
                               'budget_branch': p+0x1e, 'index_branch': p+0x24, 'writeback': st.pc})
        self.writebacks = {row['writeback'] for row in self.rings}

        # Exact stack-only deterministic loops permitted in compressed traces.
        shape(w, 0x8400c9fe, 'st', a=2, imm=4, width=4, size=2)
        shape(w, 0x8400ca00, 'ld', 15, 2, imm=4, width=4, size=2)
        shape(w, 0x8400ca02, 'lui', 14, imm=0x18000, size=2)
        shape(w, 0x8400ca04, 'addi', 14, 14, imm=0x69f, size=4)
        shape(w, 0x8400ca08, 'bltu', a=14, b=15, imm=0x1e, size=4)
        shape(w, 0x8400ca0c, 'ld', 15, 2, imm=3, width=1, size=4)
        shape(w, 0x8400ca10, 'addi', 15, 15, imm=1, size=2)
        shape(w, 0x8400ca12, 'andi', 15, 15, imm=255, size=4)
        shape(w, 0x8400ca16, 'st', a=2, b=15, imm=3, width=1, size=4)
        shape(w, 0x8400ca1a, 'ld', 15, 2, imm=4, width=4, size=2)
        shape(w, 0x8400ca1c, 'addi', 15, 15, imm=1, size=2)
        shape(w, 0x8400ca1e, 'st', a=2, b=15, imm=4, width=4, size=2)
        shape(w, 0x8400ca20, 'ld', 15, 2, imm=4, width=4, size=2)
        shape(w, 0x8400ca22, 'bgeu', a=14, b=15, imm=-0x16, size=4)
        shape(w, 0x8400cb02, 'addi', 15, 18, imm=0x350, size=4)
        shape(w, 0x8400cb06, 'addi', 15, 15, imm=-1, size=2)
        shape(w, 0x8400cb08, 'st', a=2, b=15, imm=12, width=4, size=2)
        shape(w, 0x8400cb0a, 'bne', a=15, imm=-4, size=2)

    def report(self, code):
        control = [{'pc': p, 'bytes': code[p-BASE:i.end-BASE].hex(), 'op': i.op,
                    'target': self.calls.get(p, i.target), 'local_successors': self.cfg[p]}
                   for p, i in self.worker.items() if i.op in BRANCHES or i.op == 'jal']
        return {'initial_checks': self.gates, 'admission_cut': CUT, 'lap_head': LAP,
                'lap_edge': [0x8400cb0c, LAP], 'post_can_reach_initial_checks': False,
                'local_instructions': len(self.insns), 'local_edges': sum(map(len, self.cfg.values())),
                'worker_instructions': len(self.worker), 'lap_instructions': len(self.repeat),
                'worker_control': control, 'return_summaries': self.calls, 'rings': self.rings}


def adjacent_setup(code, ins):
    if ins.op != 'jalr' or ins.a == 0:
        return None
    try:
        prev = decode(code, ins.pc-4)
    except VerifyError:
        return None
    if prev.end == ins.pc and prev.op in ('auipc', 'lui') and prev.d == ins.a:
        return prev
    return None


def setup_value(i):
    return u32(i.imm + (i.pc if i.op == 'auipc' else 0))


def direct_sites(code):
    """Over-approximate candidates (every halfword, possibly data or upper halves)."""
    sites = []
    for pc in range(BASE, BASE+len(code)-1, 2):
        h = word(code, pc, 2)
        if not ((h & 0x7f) in (0x6f, 0x67) or
                (h & 0xe003) in (0x2001, 0xa001) or (h & 0xf07f) in (0x8002, 0x9002)):
            continue
        try:
            i = decode(code, pc)
        except VerifyError:
            continue
        setup = adjacent_setup(code, i)
        target = i.target if i.op == 'jal' else None
        if setup is not None:
            target = u32(setup_value(setup) + i.imm) & ~1
        if target == ENTRY and i.d in (0, 1):
            sites.append({'pc': i.pc, 'bytes': code[pc-BASE:i.end-BASE].hex(), 'target': target,
                          'link': i.end if i.d else None, 'size': i.size,
                          'setup_pc': setup.pc if setup is not None else None})
    return sites


def num(x):
    try:
        v = int(x, 0) if type(x) is str else x
    except ValueError as exc:
        raise VerifyError(f'invalid RV32 number {x!r}') from exc
    need(type(v) is int and 0 <= v <= MASK, f'expected unsigned RV32 number, got {x!r}')
    return v


def schema(x, keys, optional=''):
    keys, optional = set(keys.split()), set(optional.split())
    need(isinstance(x, dict) and keys <= x.keys() <= keys | optional, f'bad fields: expected {sorted(keys)} (+ {sorted(optional)})')


def entry_edge(code, entry):
    schema(entry, 'pc sp', 'ra prev')
    need(num(entry['pc']) == ENTRY, 'trace must start at original function entry c9b0, not an interior PC')
    if entry.get('prev') is None:
        return {'status': 'predecessor-unobserved', 'bound': False}
    prev = entry['prev']
    schema(prev, 'pc next', 'before_ra setup_pc rs1_value')
    need(num(prev['next']) == ENTRY, 'predecessor did not enter c9b0')
    i = decode(code, num(prev['pc']))
    need(i.op in ('jal', 'jalr') and i.d in (0, 1), 'entry predecessor is not a supported call/tail')
    old_ra = num(prev['before_ra']) if 'before_ra' in prev else None
    if i.d:
        need('ra' in entry and num(entry['ra']) == i.end, 'observed entry RA does not match link PC')
    else:
        need(old_ra is not None and 'ra' in entry and old_ra == num(entry['ra']),
             'tail transfer did not preserve observed RA')
    setup_pc = None
    if i.op == 'jal':
        need('setup_pc' not in prev and 'rs1_value' not in prev, 'direct jump does not use register setup')
        dest, status = i.target, 'bound-direct'
    else:
        need('rs1_value' in prev, 'missing observed JALR base; omit prev if it was not captured')
        base = num(prev['rs1_value'])
        need(i.a != 0 or base == 0, 'nonzero observation for x0')
        need(i.a != 1 or old_ra is None or base == old_ra, 'conflicting old RA observations')
        dest, status = u32(base+i.imm) & ~1, 'computed-predecessor-unresolved'
        if 'setup_pc' in prev:
            setup = adjacent_setup(code, i)
            setup_pc = num(prev['setup_pc'])
            need(setup is not None and setup.pc == setup_pc and setup_value(setup) == base,
                 'claimed adjacent JALR setup does not match pinned bytes/observation')
            status = 'bound-adjacent-constant'
    need(dest == ENTRY, f'decoded predecessor at {i.pc:#x} targets {dest:#x}, not c9b0')
    return {'status': status, 'bound': status.startswith('bound-'), 'site': i.pc,
            'target': dest, 'link': i.end if i.d else None, 'setup_pc': setup_pc}


def same_body(original, code, lo, hi):
    return code[lo-BASE:hi-BASE] == original[lo-BASE:hi-BASE]


class TraceCheck:
    """Check an observation stream; only a private stack/value model is updated."""
    def __init__(self, program, original, code, code_sha, trace):
        schema(trace, 'sha256 entry events', 'claims')
        need(trace['sha256'] == code_sha, 'trace is for a different CODE image')
        need(same_body(original, code, ENTRY, WORKER_END), 'selected c9b0 body is not the original')
        self.p, self.code, self.original = program, code, original
        self.entry = entry_edge(code, trace['entry'])
        ent = trace['entry']
        self.sp = num(ent['sp'])
        need(self.sp >= 0x50 and self.sp % 16 == 0, 'invalid entry SP')
        self.r = [None]*32
        self.r[0], self.r[2] = 0, self.sp
        self.r[1] = num(ent['ra']) if 'ra' in ent else None
        self.stack = {}
        self.events = trace['events']
        need(isinstance(self.events, list), 'events must be a list')
        self.claims = trace.get('claims', {})
        schema(self.claims, '', 'initial_gate_recurs local_admitted predecessor_bound')
        for key, val in self.claims.items():
            need(type(val) is bool, f'{key} must be boolean')
        need(not self.claims.get('initial_gate_recurs'), 'initial gate cannot recur in the original admitted loop')
        self.pc, self.pos = ENTRY, 0
        self.cover = Counter()
        self.stages, self.samples = [], []
        self.flag_reads, self.flag_zero_branches = Counter(), Counter()
        self.admission = None
        self.active = None  # Only one in-scope helper frame; ALLOC is an opaque boundary.

    def read_reg(self, reg):
        val = self.r[reg]
        need(val is not None, f'unknown x{reg} at {self.pc:#x}')
        return val

    def write_reg(self, reg, value):
        if reg != 0:
            self.r[reg] = u32(value)

    def take(self, kind, keys, stage=None, at=None, **expected):
        pc = self.pc if at is None else at
        need(self.pos < len(self.events), f'missing {kind} at {pc:#x}')
        e = self.events[self.pos]
        if isinstance(e, dict) and e.get('stage') == 'retired':
            raise VerifyError('retirement is not established by any c9b0 CPU event')
        schema(e, 'kind pc ' + keys, 'stage')
        need(e['kind'] == kind and num(e['pc']) == pc, f'event {self.pos}: expected {kind} at {pc:#x}')
        for field, val in expected.items():
            need(num(e[field]) == val, f'event {self.pos} at {pc:#x}: wrong {field} (expected {val:#x})')
        if 'stage' in e:
            need(stage is not None and e['stage'] == stage, f'event {self.pos}: wrong claimed stage')
        if stage is not None:
            detail = {k: num(e[k]) for k in ('addr', 'width', 'value') if k in e}
            self.stages.append({'record': self.pos, 'pc': pc, 'stage': stage, **detail})
        self.pos += 1
        return e

    def memory(self, i):
        addr = u32(self.read_reg(i.a)+i.imm)
        # Each helper reads the caller's cursor slot via a1, then stores via saved s1.
        cursor_arg_access = self.active is not None and (
            (i.pc == self.active['root']+0xa and i.op == 'ld' and i.a == 11) or
            (i.op == 'st' and i.a == 9))
        sp_mem = i.a == 2 or cursor_arg_access
        in_frame = self.sp-0x50 <= addr and addr+i.width <= self.sp
        overlap = addr < self.sp and addr+i.width > self.sp-0x50
        need(addr % i.width == 0 and sp_mem == in_frame and (sp_mem or not overlap),
             f'misaligned or aliasing memory at {i.pc:#x}')
        if cursor_arg_access:
            need(addr == self.sp-0x40+8 and i.width == 4, 'helper is not addressing the caller cursor slot')
        slot = addr, i.width
        limit = (1 << (8*i.width))-1
        if sp_mem:
            if i.op == 'ld':
                need(slot in self.stack, f'unobserved stack slot at {i.pc:#x}')
                if i.d:
                    self.r[i.d] = self.stack[slot]
            else:
                value = self.r[i.b]  # Incoming saved registers may be unknown.
                self.stack[slot] = None if value is None else value & limit
            return
        flags = [f for f in FLAGS if addr < f+4 and addr+i.width > f]
        if i.pc in FLAG_LOADS:
            need(i.op == 'ld' and addr == FLAG_LOADS[i.pc] and i.width == 4, 'wrong flag access')
            self.flag_reads[addr] += 1
        else:
            need(not flags, 'unexpected startup flag alias outside the four word loads')
        if i.op == 'ld':
            e = self.take('load', 'addr width value', addr=addr, width=i.width)
            v = num(e['value'])
            need(v <= limit, 'load data wider than access')
            self.write_reg(i.d, v)
            return
        stage = None
        if self.active is not None:
            a = self.active
            native_pc = i.pc - (a['root'] - HELPERS[0])
            if native_pc in DESC:
                need(a['result'] is not None and a['result'] != MASK
                     and a['stores'] < len(DESC) and native_pc == DESC[a['stores']],
                     'descriptor writes are not on a complete ordered successful allocation path')
                a['stores'] += 1
                if a['stores'] == len(DESC):
                    stage = 'cpu-queued'
            if native_pc == DOORBELL:
                need(a['stores'] == len(DESC), 'doorbell without descriptor writes')
                stage = 'doorbell-write'
        elif i.pc in self.p.writebacks:
            stage = 'cursor-writeback'
        self.take('store', 'addr width value', stage, addr=addr, width=i.width,
                  value=self.read_reg(i.b) & limit)

    def arithmetic(self, i):
        if i.op in ('lui', 'auipc'):
            v = i.imm + (i.pc if i.op == 'auipc' else 0)
        else:
            a = self.read_reg(i.a)
            if i.op in ('add', 'sub', 'or', 'xor', 'and'):
                b = self.read_reg(i.b)
                v = {'add': a+b, 'sub': a-b, 'or': a|b, 'xor': a^b, 'and': a&b}[i.op]
            elif i.op == 'addi':
                v = a+i.imm
            elif i.op == 'andi':
                v = a&i.imm
            elif i.op == 'slli':
                v = a << i.imm
            elif i.op == 'srli':
                v = a >> i.imm
            elif i.op == 'srai':
                v = sx(a, 32) >> i.imm
            else:
                raise VerifyError(f'unhandled arithmetic {i.op} at {i.pc:#x}')
        self.write_reg(i.d, v)

    def run_delay(self):
        head = self.pc
        sp = self.read_reg(2)
        if head == 0x8400ca0c:
            b = 0x8400ca22
            byte, count = self.stack.get((sp+3, 1)), self.stack.get((sp+4, 4))
            limit = self.read_reg(14)
            need(byte is not None and count is not None and count <= limit == 99999, 'wrong startup delay state')
            n = limit-count+1
        elif head == 0x8400cb06:
            b = 0x8400cb0a
            n = self.read_reg(15)
            need(n == 50000, 'wrong lap delay state')
        else:
            raise VerifyError(f'run not at a reviewed delay head: {head:#x}')
        ins = self.p.worker[b]
        self.take('run', 'taken next', at=b, taken=n-1, next=ins.end)
        pc = head
        while pc != b:
            nxt = self.p.worker[pc].end
            self.cover[pc, nxt] += n
            pc = nxt
        if n > 1:
            self.cover[b, head] += n-1
        self.cover[b, ins.end] += 1
        if head == 0x8400ca0c:
            self.stack[sp+3, 1], self.stack[sp+4, 4] = (byte+n) & 255, count+n
            self.write_reg(15, count+n)
        else:
            self.stack[sp+12, 4] = 0
            self.write_reg(15, 0)
        self.pc = ins.end

    def step(self, i):
        dst, cov = i.end, True
        if i.op in BRANCHES:
            taken = branch(i.op, self.read_reg(i.a), self.read_reg(i.b))
            dst = i.target if taken else i.end
            self.take('branch', 'next', next=dst)
            if i.pc-2 in FLAG_LOADS and taken:
                self.flag_zero_branches[FLAG_LOADS[i.pc-2]] += 1
            if i.pc == CUT-2 and not taken:
                need(self.admission is None, 'second admission in one invocation')
                self.admission = self.pos-1
        elif i.op == 'jal' and i.d == 0:
            dst = i.target
            self.take('jump', 'next', next=dst)
        elif i.op == 'jal':
            if i.pc in RING_CALLS:
                h = i.target
                hi = HELPER_ENDS[HELPERS.index(h)]
                need(self.active is None and same_body(self.original, self.code, h, hi),
                     'helper body was changed or nested; cannot use original body evidence')
                need(self.read_reg(11) == self.read_reg(2)+8, 'helper cursor argument mismatch')
                self.take('call', 'next link', 'helper-attempt', next=h, link=i.end)
                self.active = {'root': h, 'site': i.pc, 'link': i.end, 'result': None, 'stores': 0}
                self.write_reg(i.d, i.end)
                dst, cov = h, False  # Local summary is credited only on matching return.
            else:
                e = self.take('external', 'next link resume a0', next=i.target, link=i.end, resume=i.end)
                result = num(e['a0'])
                if i.target == ALLOC:
                    need(self.active is not None and self.active['result'] is None, 'unexpected allocator boundary')
                    self.active['result'] = result
                # Opaque returning ABI call. No modeled completion or writes outside the frame.
                for r in (1, 5, 6, 7, *range(10, 18), *range(28, 32)):
                    self.r[r] = None
                self.write_reg(10, result)
        elif i.op == 'jalr':
            a = self.active
            need(a is not None and i.pc == a['root']+0xe2, 'unmatched return')
            dst = u32(self.read_reg(i.a) + i.imm) & ~1
            need(dst == a['link'], 'helper returned to a different link PC')
            failed = a['result'] == MASK
            need(a['result'] is not None and self.read_reg(10) == int(failed)
                 and a['stores'] == (0 if failed else len(DESC)), 'helper outcome mismatch')
            self.take('return', 'next', 'allocator-failed' if failed else 'helper-return', next=dst)
            self.cover[a['site'], dst] += 1
            self.active, cov = None, False
        elif i.op in ('ld', 'st'):
            self.memory(i)
        else:
            self.arithmetic(i)
        if cov:
            self.cover[i.pc, dst] += 1
        self.pc = dst

    def verify(self):
        while self.pos < len(self.events):
            e = self.events[self.pos]
            kind = e.get('kind') if isinstance(e, dict) else None
            if kind == 'sample':
                n = self.pos
                e = self.take('sample', 'addr width value', width=4)
                addr, val = num(e['addr']), num(e['value'])
                need(addr in FLAGS, 'sample is not of a startup word')
                self.samples.append({'record': n, 'pc': self.pc, 'address': addr, 'value': val,
                                     'after_local_admission': self.admission is not None})
            elif kind == 'run' and self.pc in (0x8400ca0c, 0x8400cb06):
                self.run_delay()
            else:
                self.step(self.p.insns[self.pc])
        admitted = self.admission is not None
        for k, fact in (('local_admitted', admitted), ('predecessor_bound', self.entry['bound'])):
            need(k not in self.claims or self.claims[k] == fact, f'unsupported {k} claim')
        branches = [{'pc': i.pc, 'op': i.op, 'size': i.size, 'taken_pc': i.target, 'fallthrough_pc': i.end,
                     'taken': self.cover[i.pc, i.target], 'fallthrough': self.cover[i.pc, i.end]}
                    for i in sorted(self.p.insns.values(), key=lambda x: x.pc) if i.op in BRANCHES]
        return {'entry': self.entry, 'next_local_pc': self.pc, 'local_admitted': admitted,
                'admission_record': self.admission, 'initial_flag_reads': dict(self.flag_reads),
                'initial_zero_branches': dict(self.flag_zero_branches),
                'lap_backedges': self.cover[0x8400cb0c, LAP],
                'exercised_local_edges': len(self.cover), 'branch_coverage': branches,
                'samples_not_cpu_reads': self.samples, 'cpu_events': self.stages,
                'external_retirement': 'not-established'}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--original-code', type=Path, required=True, help='retained pristine CODE image')
    ap.add_argument('--selected-code', type=Path, help='retained s8 selected CODE image (optional)')
    ap.add_argument('--selected-manifest', type=Path, help='optional s8 manifest pin check; no manifest semantics inferred')
    ap.add_argument('--trace', type=Path, help='observation JSON for selected CODE if supplied, else original')
    args = ap.parse_args(argv)
    try:
        original = args.original_code.read_bytes()
        check_pin(original, ORIGINAL)
        program = Program(original)
        code, pin = original, ORIGINAL
        out = {'original_sha256': ORIGINAL, 'static': program.report(original),
               'original_caller_candidates': direct_sites(original)}
        if args.selected_code:
            code, pin = args.selected_code.read_bytes(), SELECTED
            check_pin(code, pin)
            i = decode(code, HOOK)
            need(i.size == 4 and i.op == 'jal' and i.d in (0, 1) and i.target == COLD_GATE,
                 's8 selected hook edge mismatch')
            if args.selected_manifest:
                need(sha(args.selected_manifest.read_bytes()) == MANIFEST, 'selected manifest digest mismatch')
            out['selected'] = {'sha256': pin, 's8_hook_edge_not_to_worker': [i.pc, i.target],
                               'hook_link': i.end if i.d else None,
                               'manifest_pin_checked': bool(args.selected_manifest),
                               'worker_identical': same_body(original, code, ENTRY, WORKER_END),
                               'helper_bodies_identical': {lo: same_body(original, code, lo, hi)
                                                           for lo, hi in zip(HELPERS, HELPER_ENDS)},
                               'caller_candidates': direct_sites(code)}
        else:
            need(not args.selected_manifest, '--selected-manifest needs --selected-code')
        if args.trace:
            trace = json.loads(args.trace.read_text(encoding='utf-8'))
            out['trace'] = TraceCheck(program, original, code, pin, trace).verify()
        out['limits'] = ['Local CFG/trace only; returns across external call boundaries are assumed/observed, not executed.',
                         'Caller candidates are byte patterns, not all proven starts; even a bound immediate edge is not a boot/guard history.',
                         'Trace facts depend on authentic input observations. No IRQ, drain, DMA or ownership release is inferred.']
        print(json.dumps(out, indent=2))
        return 0
    except (OSError, VerifyError, UnicodeError, json.JSONDecodeError) as exc:
        ap.exit(1, f'verification failed: {exc}\n')


if __name__ == '__main__':
    raise SystemExit(main())

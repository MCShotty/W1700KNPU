"""Offline RV32IMC control-flow facts for the pinned W23 raw CODE views."""
from dataclasses import dataclass
import hashlib
from pathlib import Path
from typing import Optional

BASE = 0x84000000
MASK32 = (1 << 32) - 1
PARENT, TX7, RETAIL = 'W23_PARENT', 'W23_TX7', 'W23_RETAIL'
PINS = {
    PARENT: 'e9ca8ede0b929cd86617392c7fcecf0fddebf25596352abc0682759168069d54',
    TX7: '3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b',
    RETAIL: 'e743d1b59a9ca6d043e38ff71075e8d28702a104b94abb17a4035514efda4643',
}
WORKER, STARTUP, END = 0x8400ec48, 0x8400ee0a, 0x8400ee10


class CheckError(ValueError):
    pass


def check(condition, message):
    if not condition:
        raise CheckError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def addr(value):
    return None if value is None else f'0x{value:08x}'


def read_local(path, name):
    try:
        p = Path(path)
        check(p.is_file(), f'{name}: expected a local regular file')
        return p.read_bytes()
    except OSError as exc:
        raise CheckError(f'{name}: cannot read local file') from exc


def load_images(paths):
    check(set(paths) == set(PINS), 'exactly three named CODE inputs are required')
    images = {}
    for name, digest in PINS.items():
        data = read_local(paths[name], name)
        check(sha(data) == digest, f'{name}: whole-file CODE SHA-256 mismatch')
        images[name] = data
    return images


def sx(n, bits):
    return (n ^ (1 << (bits - 1))) - (1 << (bits - 1))


B_OPS = {0: 'beq', 1: 'bne', 4: 'blt', 5: 'bge', 6: 'bltu', 7: 'bgeu'}
BRANCHES = frozenset(B_OPS.values()) | {'c.beqz', 'c.bnez'}
DIRECT = {'jal', 'c.jal', 'c.j'}
INDIRECT = {'jalr', 'c.jalr', 'c.jr'}


@dataclass(frozen=True)
class Insn:
    pc: int
    size: int
    raw: int
    op: str = 'other'
    target: Optional[int] = None
    rd: Optional[int] = None
    rs1: Optional[int] = None
    rs2: Optional[int] = None
    imm: Optional[int] = None

    @property
    def next_pc(self):
        return (self.pc + self.size) & MASK32

    @property
    def link(self):
        return self.next_pc if self.op in DIRECT | INDIRECT and self.rd else None

    def view(self):
        row = {'pc': addr(self.pc), 'bytes': self.size, 'op': self.op}
        if self.op in DIRECT | INDIRECT:
            row.update(target=addr(self.target), rd=self.rd, link=addr(self.link))
            if self.op in INDIRECT:
                row.update(rs1=self.rs1, imm=self.imm)
        if self.op in BRANCHES:
            row.update(target=addr(self.target), not_taken=addr(self.next_pc),
                       rs1=self.rs1, rs2=self.rs2)
        return row


def decode(data, pc, base=BASE):
    """Decode at an instruction boundary. Other instructions retain their width."""
    off = pc - base
    check(0 <= pc <= MASK32 and pc % 2 == 0 and 0 <= off <= len(data) - 2,
          f'invalid instruction address {addr(pc)}')
    h = int.from_bytes(data[off:off + 2], 'little')
    q, f = h & 3, h >> 13
    if q != 3:
        if q == 1 and f in (1, 5):   # RV32 only: this f=1 is C.JAL, not C.ADDIW.
            u = ((h >> 12 & 1) << 11 | (h >> 11 & 1) << 4 |
                 (h >> 9 & 3) << 8 | (h >> 8 & 1) << 10 |
                 (h >> 7 & 1) << 6 | (h >> 6 & 1) << 7 |
                 (h >> 3 & 7) << 1 | (h >> 2 & 1) << 5)
            return Insn(pc, 2, h, 'c.jal' if f == 1 else 'c.j',
                        (pc + sx(u, 12)) & MASK32, int(f == 1))
        if q == 1 and f in (6, 7):
            u = ((h >> 12 & 1) << 8 | (h >> 10 & 3) << 3 |
                 (h >> 5 & 3) << 6 | (h >> 3 & 3) << 1 | (h >> 2 & 1) << 5)
            return Insn(pc, 2, h, 'c.beqz' if f == 6 else 'c.bnez',
                        (pc + sx(u, 9)) & MASK32, rs1=8 + (h >> 7 & 7), rs2=0)
        r = h >> 7 & 31
        if q == 2 and h >> 13 == 4 and (h >> 2 & 31) == 0 and r:
            linked = bool(h & 0x1000)
            return Insn(pc, 2, h, 'c.jalr' if linked else 'c.jr',
                        rd=int(linked), rs1=r, imm=0)
        if q == 0 and f == 2:
            u = (h >> 10 & 7) << 3 | (h >> 6 & 1) << 2 | (h >> 5 & 1) << 6
            return Insn(pc, 2, h, 'c.lw', rd=8 + (h >> 2 & 7),
                        rs1=8 + (h >> 7 & 7), imm=u)
        return Insn(pc, 2, h)

    check(h & 0x1f != 0x1f, f'unsupported instruction length at {addr(pc)}')
    check(off <= len(data) - 4, f'truncated 32-bit instruction at {addr(pc)}')
    w = int.from_bytes(data[off:off + 4], 'little')
    op, rd, f, r1, r2 = w & 127, w >> 7 & 31, w >> 12 & 7, w >> 15 & 31, w >> 20 & 31
    if op == 0x6f:
        u = ((w >> 31) << 20 | (w >> 12 & 255) << 12 |
             (w >> 20 & 1) << 11 | (w >> 21 & 1023) << 1)
        return Insn(pc, 4, w, 'jal', (pc + sx(u, 21)) & MASK32, rd)
    if op == 0x63:
        check(f in B_OPS, f'reserved branch at {addr(pc)}')
        u = (w >> 31) << 12 | (w >> 7 & 1) << 11 | (w >> 25 & 63) << 5 | (w >> 8 & 15) << 1
        return Insn(pc, 4, w, B_OPS[f], (pc + sx(u, 13)) & MASK32, rs1=r1, rs2=r2)
    if op in (0x67, 0x13) and f == 0:
        return Insn(pc, 4, w, 'jalr' if op == 0x67 else 'addi', rd=rd, rs1=r1, imm=sx(w >> 20, 12))
    if op in (0x17, 0x37):
        return Insn(pc, 4, w, 'auipc' if op == 0x17 else 'lui', rd=rd, imm=w & 0xfffff000)
    if op == 0x03 and f in (2, 4, 5):
        return Insn(pc, 4, w, {2: 'lw', 4: 'lbu', 5: 'lhu'}[f], rd=rd, rs1=r1, imm=sx(w >> 20, 12))
    if op == 0x23 and f == 0:
        return Insn(pc, 4, w, 'sb', rs1=r1, rs2=r2, imm=sx((w >> 25) << 5 | rd, 12))
    return Insn(pc, 4, w)


def walk(data, start, end):
    """Linear instruction boundaries in a scoped code interval, not a halfword scan."""
    out = {}
    pc = start
    while pc < end:
        i = decode(data, pc)
        out[pc] = i
        pc += i.size
    check(pc == end, f'instruction crosses scoped boundary {addr(end)}')
    return out


def get(table, pc):
    check(pc in table, f'expected instruction boundary at {addr(pc)}')
    return table[pc]


def expect_jump(i, op, target, rd, link):
    check((i.op, i.target, i.rd, i.link) == (op, target, rd, link),
          f'{addr(i.pc)}: wrong jump kind, target, rd or architectural link')


# Native assembly anchors, s2/s3. (The last four calls are not admission.)
BAND_CALLS = (
    (0x8400ed20, 'c.jal', 0x8400e87a, 1, 0x8400ed22, 'credit', 1),
    (0x8400ed68, 'c.jal', 0x8400e87a, 1, 0x8400ed6a, 'credit', 0),
    (0x8400ed8e, 'jal', 0x84009da4, 1, 0x8400ed92, 'service', 1),
    (0x8400edd8, 'jal', 0x84009da4, 1, 0x8400eddc, 'service', 0),
)
EARLY_GUARDS = (
    (0x8400ec80, 'c.beqz', 15, 0, 0x8400ec7e),
    (0x8400ec8a, 'c.beqz', 15, 0, 0x8400ec7e),
    (0x8400ec90, 'bne', 13, 15, 0x8400ec7e),
    (0x8400ecc6, 'beq', 19, 15, 0x8400ecee),
    (0x8400ecea, 'bne', 19, 15, 0x8400ecca),
)
LATE_GUARDS = (
    (0x8400ed06, 'bltu', 14, 15, 0x8400ede2),
    (0x8400ed14, 'bgeu', 9, 8, 0x8400edf0),
    (0x8400ed22, 'bne', 8, 9, 0x8400ed88),
    (0x8400ed4e, 'bgeu', 14, 15, 0x8400edaa),
    (0x8400ed5c, 'bgeu', 9, 8, 0x8400edb8),
    (0x8400ed6a, 'bne', 8, 9, 0x8400edd2),
    (0x8400ed92, 'bgeu', 21, 8, 0x8400ed26),
    (0x8400eda6, 'bltu', 14, 15, 0x8400ed52),
    (0x8400edb4, 'bltu', 9, 8, 0x8400ed60),
    (0x8400eddc, 'bltu', 21, 8, 0x8400ecc2),
    (0x8400edec, 'bltu', 9, 8, 0x8400ed18),
)


def guards(table, rows):
    for pc, op, r1, r2, target in rows:
        i = get(table, pc)
        check((i.op, i.rs1, i.rs2, i.target) == (op, r1, r2, target), f'{addr(pc)}: wrong guard')


def band_calls(table):
    out = []
    for pc, op, target, rd, link, role, band in BAND_CALLS:
        i = get(table, pc)
        expect_jump(i, op, target, rd, link)
        out.append(dict(i.view(), role=role, band=band, a0=band,
                        credit_threshold=6 if role == 'credit' else 7,
                        a1=None if role == 'credit' else 'credit_before_decrement - 7'))
    return out


def succ(i):
    if i.op in BRANCHES:
        return i.next_pc, i.target
    if i.op in DIRECT | INDIRECT:
        # Link != proof of return. This is only a local may-continue edge.
        return tuple(v for v in (i.target, i.link) if v is not None)
    return (i.next_pc,)


def reachable(table, start, omit=()):
    omit = set(omit)
    seen, todo = set(), [start]
    while todo:
        pc = todo.pop()
        if pc in table and pc not in seen:
            seen.add(pc)
            todo.extend(n for n in succ(table[pc]) if (pc, n) not in omit)
    return seen


def native_proof(t):
    expect_jump(get(t, 0x8400ee0e), 'c.jal', WORKER, 1, END)
    expect_jump(get(t, 0x8400eca4), 'jal', 0x840048f4, 1, 0x8400eca8)
    guards(t, EARLY_GUARDS + LATE_GUARDS)
    for i in t.values():
        for n in succ(i):
            check(not WORKER <= n < END or n in t, f'native edge into middle of instruction at {addr(n)}')

    reads = []
    for role, high, low, pc, kind, width, reg, dst, predicate in (
        ('start', 0x8400ec64, 0x8400ec68, 0x8400ec7e, 'c.lw', 4, 14, 0x3e904708, 'nonzero'),
        ('feature', 0x8400ec6c, 0x8400ec70, 0x8400ec82, 'lbu', 1, 12, 0x3e9046fa, 'nonzero'),
        ('mode', 0x8400ec74, 0x8400ec78, 0x8400ec8c, 'lbu', 1, 18, 0x3e9046f9, 'equals 3'),
    ):
        h, l, r = get(t, high), get(t, low), get(t, pc)
        check((h.op, h.rd, l.op, l.rd, l.rs1, r.op, r.rs1, r.rd) ==
              ('auipc', reg, 'addi', reg, reg, kind, reg, 15), f'native {role} load sequence')
        check((high + h.imm + l.imm + r.imm) & MASK32 == dst, f'native {role} address')
        reads.append({'field': role, 'pc': addr(pc), 'address': addr(dst), 'bytes': width, 'predicate': predicate})
    for high, pc, base, value in ((0x8400eccc, 0x8400ecd0, 14, 15), (0x8400ecee, 0x8400ecf2, 15, 0)):
        h, s = get(t, high), get(t, pc)
        check((h.op, h.rd, s.op, s.rs1, s.rs2) == ('auipc', base, 'sb', base, value), 'native idle marker stores')
        check((high + h.imm + s.imm) & MASK32 == 0x3e9046f7, 'native idle marker address')

    calls = [row[0] for row in BAND_CALLS]
    check(set(calls) <= reachable(t, STARTUP), 'native call sites not reachable in local may-CFG')
    cuts = []
    for name, edges, excluded in (
        ('start word nonzero', [(0x8400ec80, 0x8400ec82)], calls),
        ('feature byte nonzero', [(0x8400ec8a, 0x8400ec8c)], calls),
        ('startup mode 3', [(0x8400ec90, 0x8400ec94)], calls),
        ('outer or idle mode 3', [(0x8400ecc6, 0x8400ecee), (0x8400ecea, 0x8400ecee)], calls),
        ('band 1 credit', [(0x8400ed14, 0x8400ed18), (0x8400edec, 0x8400ed18)], [calls[0], calls[2]]),
        ('band 0 credit', [(0x8400ed5c, 0x8400ed60), (0x8400edb4, 0x8400ed60)], [calls[1], calls[3]]),
        ('band 1 service', [(0x8400ed22, 0x8400ed88)], [calls[2]]),
        ('band 0 service', [(0x8400ed6a, 0x8400edd2)], [calls[3]]),
    ):
        check(all(b in succ(get(t, a)) for a, b in edges), f'not a native CFG edge: {name}')
        check(not set(excluded) & reachable(t, STARTUP, edges), f'native CFG cut failed: {name}')
        cuts.append({'condition': name, 'edges': [[addr(a), addr(b)] for a, b in edges],
                     'excluded_call_sites': [addr(p) for p in excluded]})
    return {'startup_reads': reads, 'idle_marker_address': addr(0x3e9046f7),
            'early_guards': [get(t, row[0]).view() for row in EARLY_GUARDS],
            'native_local_cfg_cuts': cuts}


def phase(pc):
    # Scope from the native instruction map. Classify the site, not the
    # callee's protocol, which is not proven by the immediate in a JAL.
    if STARTUP <= pc < END or WORKER <= pc < 0x8400eca8:
        return 'startup'
    if 0x8400ecca <= pc < 0x8400ecee:
        return 'idle'
    if 0x8400eca8 <= pc < 0x8400ed06:
        return 'outer'
    return 'later'


def flow_report(images):
    tables = {name: walk(data, WORKER, STARTUP) | walk(data, STARTUP, END)
              for name, data in images.items()}
    retail = tables[RETAIL]
    native = native_proof(retail)
    per_image = {}
    for name in PINS:
        table = tables[name]
        guards(table, LATE_GUARDS)
        redirects = []
        for i in table.values():
            old = retail.get(i.pc)
            if i.op not in DIRECT or (old is not None and old.raw == i.raw and old.size == i.size):
                continue
            cover = [j.view() for j in retail.values() if j.pc < i.pc + i.size and i.pc < j.pc + j.size]
            redirects.append(dict(i.view(), phase=phase(i.pc), retail_overlap=cover))
        selected = [row for row in redirects if row['phase'] != 'later']
        if name != RETAIL:
            check({r['phase'] for r in selected} == {'startup', 'outer', 'idle'},
                  f'{name}: expected startup, outer and idle redirect phases')
        per_image[name] = {
            'startup_entry': get(table, STARTUP).view(),
            'native_startup_call_slot': table[0x8400ee0e].view() if 0x8400ee0e in table else None,
            'worker_entry': get(table, WORKER).view(),
            'selected_redirects_vs_retail': selected,
            'later_redirects_vs_retail': [r for r in redirects if r['phase'] == 'later'],
            'branch_dependent_calls': band_calls(table),
        }
    return {
        'scope': 'raw RV32IMC direct edges; links are architectural, not observed returns',
        'native': native,
        'later_guards': [get(retail, row[0]).view() for row in LATE_GUARDS],
        'per_image': per_image,
    }

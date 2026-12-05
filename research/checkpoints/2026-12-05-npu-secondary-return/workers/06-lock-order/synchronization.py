"""Offline checks of a normalized W27 secondary-return recording (see README.md)."""
import argparse
import json
from pathlib import Path

U32 = 0xffffffff
N = 0x4000
P = 0x84004d00
PUBLIC, SITE, EPI, TAIL = (P+i for i in (0x0e, 0x22, 0x5a, 0x7c))
ACQ, STATUS, REL, REL_END = 0x840064b4, 0x840064f4, 0x8400651c, 0x8400655c
SELECT, BODY, CEILING = 0x84059800, 0x8405981c, 0x84059c00
LOCK, STATPTR, SEM = 0x3e901ba8, 0x3e901f08, 0x1ec03000
ABI = (2, 3, 4, 8, 9, *range(18, 28))
CSR = 0xf1402573
PROLOGUE = (0x0e, 0x10, 0x12, 0x14, 0x18, 0x1c, 0x1e)
NATIVE = (0x22, 0x26, 0x28, 0x2c, 0x30, 0x32, 0x36, 0x38, 0x3c, 0x40,
          0x42, 0x44, 0x48, 0x4a, 0x4c, 0x50, 0x52)
EPILOGUE = (0x5a, 0x5c, 0x60, 0x64, 0x68, 0x6a, 0x6c, 0x6e, 0x72, 0x76, 0x7a, 0x7c)
NATIVE_MEMORY = {0x26: 0x4394, 0x2c: 0x7d81d783, 0x30: 0x4318, 0x40: 0x4210,
                 0x44: 0x869023, 0x4c: 0x7ee1a223, 0x54: 0x4e18, 0x58: 0xce18,
                 0x6e: 0x7cf19c23}
CUTS = ('status', 'table', 'stat', 'cursor', 'release', 'complete')


class Invalid(ValueError):
    pass


def need(ok, why):
    if not ok:
        raise Invalid(why)


def uint(x, top=U32):
    return type(x) is int and 0 <= x <= top


def vector(x, n):
    return isinstance(x, list) and len(x) == n


def signed(x, bits):
    k = 1 << (bits-1)
    return (x ^ k) - k


def abi(x):
    return tuple(x[i] for i in ABI)


class Snapshot:
    def __init__(self, regions):
        self.regions = []
        need(isinstance(regions, list) and regions, 'missing byte snapshots')
        for row in regions:
            need(vector(row, 3), 'region must be [base, before_hex, after_hex]')
            a, before, after = row
            need(uint(a) and isinstance(before, str) and isinstance(after, str), 'invalid region')
            b, c = bytes.fromhex(before), bytes.fromhex(after)
            need(0 < len(b) == len(c) and a + len(b) <= U32+1, 'invalid region extent')
            self.regions.append((a, b, c))
        self.regions.sort(key=lambda r: r[0])
        need(all(a + len(b) <= d for (a, b, _), (d, _, _) in
                 zip(self.regions, self.regions[1:])), 'overlapping regions')
        self.shadow = [bytearray(b) for _, b, _ in self.regions]

    def locate(self, a, n):
        for i, (base, b, _) in enumerate(self.regions):
            if base <= a and a + n <= base + len(b):
                return i, a-base
        raise Invalid(f'uncaptured bytes at {a:#x}+{n}')

    def read(self, a, n, before=True):
        i, k = self.locate(a, n)
        b = self.regions[i][1] if before else self.shadow[i]
        return int.from_bytes(b[k:k+n], 'little')

    def observe(self, how, a, n, v):
        if how == 'r':
            need(self.read(a, n, before=False) == v, f'read/snapshot mismatch at {a:#x}')
        else:
            i, k = self.locate(a, n)
            self.shadow[i][k:k+n] = v.to_bytes(n, 'little')

    def finish(self):
        for b, (a, _, after) in zip(self.shadow, self.regions):
            need(b == after, f'unrecorded or missing state change in region {a:#x}')


class Trace:
    def __init__(self, obj):
        fields = {'variant', 'cut', 'ret', 'hart', 'hart_model', 'modeled', 'visits', 'accesses',
                  'regions', 'held_id', 'resident_slots', 'guard'}
        need(isinstance(obj, dict) and set(obj) == fields, 'unsupported receipt shape')
        self.variant, self.cut, self.ret = (obj[k] for k in ('variant', 'cut', 'ret'))
        need(self.variant in ('native', 'w27') and self.cut in CUTS, 'unsupported variant/cut')
        need(uint(self.ret, 0) if self.cut == 'complete' else self.ret is None,
             'completion word absent, non-normal, or claimed at a stop')
        self.hart, self.hart_model, self.modeled = (obj[k] for k in ('hart', 'hart_model', 'modeled'))
        need(uint(self.hart, 7) and (self.hart_model is None or
             self.hart_model == 'mhartid' and self.hart != 0), 'unsupported hart observation')
        self.visits, self.accesses = obj['visits'], obj['accesses']
        need(isinstance(self.visits, list) and len(self.visits) >= 2, 'missing visits')
        for row in self.visits:
            need(vector(row, 3), 'a visit is [pc, word-or-null, registers-or-null]')
            pc, w, x = row
            need(uint(pc) and pc % 2 == 0, 'invalid visit PC')
            need(w is None or uint(w) and (w & 3 == 3 or w <= 0xffff), 'invalid instruction word')
            need(x is None or vector(x, 32) and all(uint(v) for v in x) and x[0] == 0,
                 'invalid register sample')
        self.pc = [row[0] for row in self.visits]
        self.last = len(self.pc)-1
        need(isinstance(self.modeled, list) and all(uint(i, self.last-1) for i in self.modeled),
             'invalid model indices')
        need(isinstance(self.accesses, list), 'missing access stream')
        prev = -1
        for row in self.accesses:
            need(vector(row, 5), 'an access is [visit, r/w, address, width, value]')
            i, mode, at, n, v = row
            need(uint(i, self.last-1) and prev < i and mode in ('r', 'w') and
                 type(n) is int and n in (2, 4) and uint(at) and at % n == 0 and
                 uint(v, (1 << (8*n))-1), 'unordered or malformed access (terminal visit is passive)')
            prev = i
        self.mem = Snapshot(obj['regions'])

    def one(self, pc, lo=0, hi=None):
        hits = [i for i in range(lo, len(self.pc) if hi is None else hi) if self.pc[i] == pc]
        need(len(hits) == 1, f'expected one visit to {pc:#x}')
        return hits[0]

    def regs(self, i):
        need(0 <= i <= self.last and self.visits[i][2] is not None, 'missing register witness')
        return self.visits[i][2]

    def insn(self, i):
        need(0 <= i <= self.last and self.visits[i][1] is not None, 'missing instruction witness')
        return self.pc[i], self.visits[i][1], self.regs(i)


def edge(t, i, rd, ret=False, jal4=False):
    """Check a sampled transfer and its immediately following observation."""
    pc, w, x = t.insn(i)
    size, is_ret = (4 if w & 3 == 3 else 2), False
    if w & 0x7f == 0x6f:  # JAL
        dst = pc + signed(((w >> 11) & 0x100000) | (w & 0xff000) |
                          ((w >> 9) & 0x800) | ((w >> 20) & 0x7fe), 21)
        link = (w >> 7) & 31
    elif not jal4 and w & 0x707f == 0x67:  # JALR
        rs, disp, link = (w >> 15) & 31, signed(w >> 20, 12), (w >> 7) & 31
        dst = (x[rs] + disp) & ~1
        is_ret = (rs, disp, link) == (1, 0, 0)
    elif not jal4 and size == 2 and w & 3 == 1 and (w >> 13) in (1, 5):
        imm = (((w & 0x1000) >> 1) | ((w & 0x800) >> 7) | ((w & 0x600) >> 1) |
               ((w & 0x100) << 2) | ((w & 0x80) >> 1) | ((w & 0x40) << 1) |
               ((w & 0x38) >> 2) | ((w & 4) << 3))
        dst, link = pc + signed(imm, 12), int(w >> 13 == 1)  # C.J / C.JAL
    elif not jal4 and size == 2 and w & 0xe07f == 0x8002 and (w >> 7) & 31:
        rs, link = (w >> 7) & 31, (w >> 12) & 1
        dst, is_ret = x[rs] & ~1, (rs, link) == (1, 0)  # C.JR / C.JALR
    else:
        raise Invalid(f'no expected control transfer at {pc:#x}')
    expected = x.copy()
    if rd:
        expected[rd] = (pc + size) & U32
    need(link == rd and is_ret == ret and (not ret or x[1] == dst) and i < t.last and
         t.pc[i+1] == (dst & U32) and t.regs(i+1) == expected, f'wrong transfer or link at {pc:#x}')
    return (pc + size) & U32


def path(t, lo, hi, offsets, cut=None):
    if cut is not None:
        need(cut in offsets, 'cut unavailable on this path')
        offsets = offsets[:offsets.index(cut)+1]
    need(t.pc[lo:hi] == [P+p for p in offsets], 'wrong native public itinerary')


def hart_visit(t, lo, hi, lower, upper, link):
    hits = [i for i in range(lo, hi) if t.visits[i][1] == CSR]
    need(len(hits) == 1, 'missing or repeated mhartid observation')
    i = hits[0]
    hp = t.pc[i]
    need(lo < i and i+2 < hi and lower <= t.pc[i-1] < upper and
         lower <= t.pc[i+2] < upper and t.pc[i+1] == hp+4 and hp >= 0x84000000 and
         not PUBLIC-4 <= hp <= P+0x80 and not SELECT-4 <= hp < CEILING,
         'mhartid outside the native helper call/return')
    need(edge(t, i-1, 1) == link and t.pc[i+2] == link, 'wrong mhartid helper link')
    expected = t.regs(i).copy()
    expected[10] = t.hart
    need(t.regs(i+1) == expected, 'mhartid changed state other than a0 or returned wrong hart')
    edge(t, i+1, 0, ret=True)
    need(all(lower <= t.pc[j] < upper for j in range(lo, hi) if j not in (i, i+1)),
         'visit outside native lock helper')
    return i


def check_control(t, public, old, stats):
    """Validate the explicit caller, public path, and observed identity/lock edges."""
    cut = t.cut
    start = t.regs(0)
    need(public in (1, 2), 'no explicit single-call caller')
    if public == 2:
        pc, w, x = t.insn(0)
        rd = (w >> 7) & 31
        pair = t.insn(1)[1]
        need(w & 0x7f == 0x17 and rd and t.pc[1] == pc+4 and pair & 0x707f == 0x67 and
             (pair >> 15) & 31 == rd, 'caller is not an observed AUIPC/JALR pair')
        expected = x.copy()
        expected[rd] = (pc + (w & 0xfffff000)) & U32
        need(t.regs(1) == expected, 'wrong explicit caller target setup')
    resume = edge(t, public-1, 1, jal4=(public == 1))
    need(all(not PUBLIC <= pc <= P+0x80 and not ACQ <= pc < REL_END and
             not SELECT <= pc < CEILING for pc in (*t.pc[:public], resume)), 'caller overlaps callee')
    entry = t.regs(public)
    raw = start[10]
    need(abi(entry) == abi(start) and entry[10] == raw and start[2] >= 16 and
         start[2] % 16 == 0, 'wrong public caller ABI')
    acq = public + len(PROLOGUE)
    path(t, public, acq, PROLOGUE)
    need(acq <= t.last and t.pc[acq] == ACQ, 'missing original public acquire call')
    need(edge(t, acq-1, 1, jal4=True) == SITE, 'wrong public acquire link')
    a = t.regs(acq)
    saved = start.copy()
    saved[2] -= 16
    frame = saved.copy()
    frame[8] = raw
    need(a[10] == LOCK and abi(a) == abi(frame), 'wrong acquire argument or public frame')

    site = len(t.pc) if cut == 'status' else t.one(SITE)
    ha = hart_visit(t, acq, site, ACQ, REL, 0x840064c0)
    need(ha+2 <= t.one(STATUS, acq, site), 'status before identity observation')
    zones = {'acquire': range(acq, site), 'request': range(ha+2, site)}
    harts = [ha]
    if cut == 'status':
        need(t.pc[-1] == STATUS, 'not stopped before native status load')
    else:
        edge(t, site-1, 0, ret=True)
        need(t.regs(site)[10] == 0 and abi(t.regs(site)) == abi(a), 'no matching acquire return')
        rel = t.one(REL) if cut in ('release', 'complete') else len(t.pc)
        bound = {'table': 0x44, 'stat': 0x58, 'cursor': 0x6e}.get(cut)
        has_epi = cut not in ('table', 'stat')
        if t.variant == 'native':
            path(t, site, rel, NATIVE + ((0x54, 0x56, 0x58) if stats else ()) + EPILOGUE, bound)
            need(t.insn(site)[1] == 0x7e018793, 'wrong original instruction at acquire return')
            zones['body'] = range(site, rel)
        else:
            need(site < t.last and t.pc[site+1] == SELECT, 'missing W27 dispatch')
            edge(t, site, 0, jal4=True)
            b = t.one(BODY, site+1, rel)
            need(site+1 < b and all(SELECT <= pc < BODY for pc in t.pc[site+1:b]), 'wrong selector path')
            link = edge(t, b-1, 1)
            need(SELECT <= link < BODY and t.regs(b)[10] == raw and abi(t.regs(b)) == abi(a),
                 'wrong normal body call')
            end = rel
            if has_epi:
                e = t.one(EPI, b+1, rel)
                end = t.one(link, b+1, e)
                edge(t, end-1, 0, ret=True)
                need(t.regs(end)[10] == old+1 and abi(t.regs(end)) == abi(a) and
                     all(SELECT <= pc < BODY for pc in t.pc[end:e]), 'wrong body return to glue')
                edge(t, e-1, 0)
                path(t, e, rel, EPILOGUE, bound)
            need(all(BODY <= pc < CEILING for pc in t.pc[b:end]), 'visit outside ordinary W27 body')
            zones['body'] = range(b, end)
        if has_epi:
            e = t.one(EPI, site, rel)
            need(t.regs(e)[15] == old+1 and abi(t.regs(e)) == abi(a), 'wrong pre-wrap cursor or frame')
            c = t.regs(t.one(P+0x6e, e, rel))
            need(c[1] == resume and abi(c) == abi(saved), 'native restores not observed before cursor SH')
        zones['cursor'] = range(site, rel)
        if rel < len(t.pc):
            need(t.pc[rel-1] == TAIL, 'missing original public release tail')
            edge(t, rel-1, 0, jal4=True)
            x = t.regs(rel)
            need(x[1] == resume and x[10] == LOCK and abi(x) == abi(start), 'wrong native release ABI')
            end = t.last if cut == 'complete' else len(t.pc)
            hr = hart_visit(t, rel, end, REL, REL_END, 0x84006528)
            need(t.pc[ha] == t.pc[hr], 'different identity helpers in acquire and release')
            harts.append(hr)
            zones.update(release=range(rel, end), release_store=range(hr+2, end))
            if cut == 'complete':
                edge(t, end-1, 0, ret=True)
                x = t.regs(end)
                need(t.pc[end] == resume and x[1] == resume and abi(x) == abi(start) and x[10] == t.ret,
                     'no observed return to preserved explicit caller')
    identity_pcs = (t.pc[ha], t.pc[ha]+4)
    need([j for j, pc in enumerate(t.pc) if pc in identity_pcs] == [j for i in harts for j in (i, i+1)] and
         harts == [i for i, (_, w, _) in enumerate(t.visits) if w == CSR] and
         t.modeled == (harts if t.hart_model else []), 'unexpected identity/model evidence')
    return zones


def operand(t, i):
    """Decode only the observed scalar-access operand, not instruction execution."""
    pc, w, x = t.insn(i)
    if w & 3 == 3:
        op, f, rs = w & 127, (w >> 12) & 7, (w >> 15) & 31
        v = None
        if op == 3 and f in (2, 5):  # LW, LHU
            off, n = signed(w >> 20, 12), 4 if f == 2 else 2
        elif op == 0x23 and f in (1, 2):  # SH, SW
            off, n = signed(((w >> 25) << 5) | ((w >> 7) & 31), 12), 2 if f == 1 else 4
            v = x[(w >> 20) & 31]
        else:
            raise Invalid(f'expected a scalar access instruction at {pc:#x}')
    elif w & 0xe003 in (0x4000, 0xc000):  # C.LW, C.SW
        rs, n = 8 + ((w >> 7) & 7), 4
        off = ((w >> 7) & 0x38) | ((w >> 4) & 4) | ((w << 1) & 0x40)
        v = x[8 + ((w >> 2) & 7)] if w & 0x8000 else None
    else:
        raise Invalid(f'expected a non-stack access instruction at {pc:#x}')
    at = (x[rs] + off) & U32
    return ('r', at, n, None) if v is None else ('w', at, n, v & ((1 << (8*n))-1))


def fixture(t, obj, public):
    """Check snapshot geometry and the externally supplied healthy ownership inventory."""
    m, x = t.mem, t.regs(public)
    gp, ident = x[3], x[10] & 0xffff
    tab, cur, total = gp+0x7e0, gp+0x7d8, gp+0x7e4
    table, old, count, stat = m.read(tab, 4), m.read(cur, 2), m.read(total, 4), m.read(STATPTR, 4)
    guard, held, resident = (obj[k] for k in ('guard', 'held_id', 'resident_slots'))
    need(ident < N and uint(held, N-1) and ident == held and old < N and table % 2 == 0 and
         uint(guard) and 0 < guard <= table and isinstance(resident, list) and
         all(uint(i, N-1) for i in resident), 'invalid secondary fixture')
    need(len(set(resident)) == len(resident) and old not in resident, 'no free producer slot')
    m.locate(table-guard, 2*N+2*guard)
    tokens = {m.read(table+2*i, 2) for i in resident}
    need(len(tokens) == len(resident) and ident not in tokens and all(i < N for i in tokens),
         'invalid or already resident token (including held-back slots)')
    at_stat = stat+0x18 if stat else None
    fields = [(table-guard, 2*N+2*guard), (cur, 2), (tab, 4), (total, 4), (LOCK, 4),
              (STATPTR, 4), (SEM, 0x1000)] + ([(at_stat, 4)] if stat else [])
    fields.sort()
    need(all(a+n <= b for (a, n), (b, _) in zip(fields, fields[1:])) and
         all(a+n <= U32+1 for a, n in fields) and all(a % 4 == 0 for a in (tab, total, stat)) and
         not any(a <= pc < a+n for a, n in fields for pc in t.pc), 'aliased, wrapping, or unaligned fixture')
    sel = m.read(LOCK, 4)
    vstat = m.read(at_stat, 4) if stat else None
    return tab, cur, total, table, old, count, stat, vstat, sel, ident


def check_accesses(t, f, zones):
    """Independent exact footprint/order check; replay only supplied observations."""
    tab, cur, total, table, old, count, stat, vstat, sel, ident = f
    slot, hart = 4*(sel & 31), t.hart << 8
    request, status = SEM+0x180+slot, SEM+((t.hart & 3) << 10)+slot
    release = status+0x200
    native = t.variant == 'native'
    # Rules are assertions, not events or status inputs. The cut names an excluded rule.
    rules = [
        ('acquire-selector', 'acquire', None, 'r', LOCK, 4, sel),
        ('request', 'request', None, 'w', request, 4, hart | 0x40),
        ('status', 'request', STATUS, 'r', status, 4, hart | 0x10000),
        ('table-pointer', 'body', P+0x26 if native else None, 'r', tab, 4, table),
        ('old-cursor', 'body', P+0x2c if native else None, 'r', cur, 2, old),
        ('total-read', 'body', P+0x30 if native else None, 'r', total, 4, count),
        ('stat-pointer', 'body', P+0x40 if native else None, 'r', STATPTR, 4, stat),
        ('table', 'body', P+0x44 if native else None, 'w', table+2*old, 2, ident),
        ('total-write', 'body', P+0x4c if native else None, 'w', total, 4, (count+1) & U32),
    ]
    if stat:
        rules += [('stat-read', 'body', P+0x54 if native else None, 'r', stat+0x18, 4, vstat),
                  ('stat', 'body', P+0x58 if native else None, 'w', stat+0x18, 4, (vstat+1) & U32)]
    rules += [('cursor', 'cursor', P+0x6e, 'w', cur, 2, (old+1) % N),
              ('release-selector', 'release', None, 'r', LOCK, 4, sel),
              ('release', 'release_store', None, 'w', release, 4, hart)]
    labels = [r[0] for r in rules]
    need(t.cut == 'complete' or t.cut in labels, 'cut not applicable to fixture')
    k = len(rules) if t.cut == 'complete' else labels.index(t.cut)
    need(len(t.accesses) == k, 'not the exact access prefix for this boundary')

    def at_rule(i, rule):
        name, zone, pc, how, at, n, v = rule
        need(i in zones.get(zone, ()) and (pc is None or pc == t.pc[i]), f'wrong position of {name}')
        if pc is not None and pc-P in NATIVE_MEMORY:
            need(t.visits[i][1] == NATIVE_MEMORY[pc-P], f'wrong native instruction for {name}')
        need(operand(t, i) == (how, at, n, v if how == 'w' else None), f'wrong operand for {name}')

    for (i, *access), rule in zip(t.accesses, rules[:k]):
        at_rule(i, rule)
        need(tuple(access) == rule[3:], f'wrong observed {rule[0]}')
        t.mem.observe(*access)
    sites = {i for i, *_ in t.accesses}
    if k < len(rules):
        at_rule(t.last, rules[k])  # No read value or write effect for the pending instruction.
        sites.add(t.last)
    access_pcs = {t.pc[i] for i in sites}
    need(all(pc not in access_pcs or i in sites for i, pc in enumerate(t.pc)),
         'unaccounted visit to a recorded access site')
    t.mem.finish()
    return int(labels.index('status') < k)


def validate(obj):
    t = Trace(obj)
    public = t.one(PUBLIC)
    f = fixture(t, obj, public)
    zones = check_control(t, public, f[4], f[6])
    status_reads = check_accesses(t, f, zones)
    return {'cut': t.cut, 'complete': t.cut == 'complete', 'observed_status_reads': status_reads,
            'accesses': len(t.accesses)}


def compare_prefix(prefix, complete):
    """Check against a separately supplied recording of the same case."""
    result = validate(prefix)
    need(not result['complete'] and validate(complete)['complete'], 'expected a prefix and a full recording')
    for key in ('variant', 'hart', 'hart_model', 'held_id', 'resident_slots', 'guard'):
        need(prefix[key] == complete[key], f'different case field: {key}')
    before = lambda o: sorted((a, bytes.fromhex(b)) for a, b, _ in o['regions'])
    need(before(prefix) == before(complete), 'different before snapshots')
    n = len(prefix['visits'])
    need(prefix['visits'] == complete['visits'][:n] and
         prefix['modeled'] == [i for i in complete['modeled'] if i < n] and
         prefix['accesses'] == [r for r in complete['accesses'] if r[0] < n-1],
         'not an observed prefix through the pending instruction')
    return result


def load(path):
    def unique(pairs):
        d = dict(pairs)
        need(len(d) == len(pairs), 'duplicate JSON field')
        return d
    return json.loads(Path(path).read_text(encoding='utf-8'), object_pairs_hook=unique)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('receipt', help='normalized recording JSON')
    parser.add_argument('--against', help='optional complete recording of the same case')
    args = parser.parse_args()
    try:
        obj = load(args.receipt)
        result = compare_prefix(obj, load(args.against)) if args.against else validate(obj)
    except (ValueError, OSError) as exc:
        parser.exit(1, f'rejected: {exc}\n')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()

"""Offline qualification of many_fifo.Many and many_linux.Host.

Put the two worker modules on PYTHONPATH. From the native smoke runner, call
    report = qualify(code, data, host)
with the *same resolved inputs* and built Host instance as the smoke trial.
This module does not load new firmware, build its own driver, or alter either
worker. Runs must be sequential (the positive witness taps Host.rx's Uc factory).

The negative replay forks the typed, fully posted pre-poll image. It installs
actual publication cuts, or varies only the host queue's availability/buffer
bookkeeping. It has no modeled RX services: any such call fails the replay.
"""
from dataclasses import dataclass
from hashlib import sha256
from struct import pack, unpack, unpack_from
from unittest.mock import patch

TOTAL, PULL, BUF = 1800, 32, 2120
NDESC, NSTAGE, NIND = 512, 128, 1536
SLOT, ENTRY, QSIZE = 24, 40, 128
GUARD = b'\xa5'
IDS = (7, 13, 2, 21, 4, 26, 19)
SPLITS = {2: (984, 816), 3: (901, 451, 448), 4: (602, 448, 395, 355),
          5: (521, 347, 311, 349, 272), 6: (425, 319, 286, 277, 263, 230),
          7: (400, 340, 280, 245, 210, 185, 140)}


class QualificationError(AssertionError):
    pass


def require(ok, reason):
    if not ok:
        raise QualificationError(reason)


@dataclass(frozen=True)
class Start:
    name: str
    head: int
    stage: int
    ind: int
    gen: int

    def wraps(self, n):
        return self.ind + 1 == NIND, self.stage + n >= NSTAGE, self.head + n >= NDESC


STARTS = (Start('plain', 37, 17, 31, 3),
          Start('indication-only', 37, 17, 1535, 7),
          Start('stage-only', 37, 124, 31, 3),
          Start('host-only', 511, 17, 31, 3),
          Start('all', 509, 126, 1535, 7))


def matrix():
    return [(g, n, m) for n in SPLITS for g in (STARTS if n == 7 else STARTS[:1])
            for m in (0, 1)]


def expected_wire(n, marker):
    require(n in SPLITS and marker in (0, 1), 'Not a qualified stimulus')
    # Independent encoding, not many_fifo.stimulus() or many_fifo.flags().
    eth = bytes.fromhex('02000000000202000000000188b5')
    body = b''.join(sha256(pack('<III', n, marker, k)).digest() for k in range(55))
    return pack('<8I', 2 << 27 | TOTAL, 0, 128, 0, 0, 0, 0, 0) + eth + body[:1754]


def rx_slots(head, n):
    return tuple((head + j) % NDESC for j in range(n))


def dma_addr(j):
    return 0x87200000 + j * 0x9000


def read(vm, addr, size):
    return int.from_bytes(vm.mem_read(addr, size), 'little')


def check_publications(n, marker, empty, shots):
    """Oracle for immutable raw snapshots taken at native source return."""
    split, wire = SPLITS[n], expected_wire(n, marker)
    require(len(empty) == n and len(shots) == n and all(len(s) == n for s in shots),
            'Missing publication cut or ring position')
    final = tuple(shots[-1])
    start = 0
    for j, (slot, page) in enumerate(final):
        require(len(slot) == len(empty[j][0]) == SLOT, f'Descriptor width at {j}')
        ctrl, info, meta, dest, _, _ = unpack('<6I', slot)
        end = start + split[j]
        expect_ctrl = 1 | split[j] << 1 | TOTAL << 15 | int(j == n-1) << 29
        expect_meta = (TOTAL << 3) | 1 if not j else 0x00140006 + j
        require(ctrl & 0x3fffffff == expect_ctrl and info >> 29 == n and
                meta == expect_meta and dest == dma_addr(j), f'Native descriptor fields at {j}')
        require(page == wire[start:end] + GUARD * (2048 - split[j]), f'Native page bytes at {j}')
        require(not (empty[j][0][0] & 1) and empty[j][1] == GUARD * 2048 and
                unpack_from('<I', empty[j][0], 12)[0] == dest, f'Unowned baseline at {j}')
        start = end
    for k, shot in enumerate(shots, 1):
        require(tuple(shot) == final[:k] + tuple(empty[k:]), f'Publication is not a stable prefix at {k}')
    return final


def prepare(f, code, data, g, n, marker):
    r = f.r
    d = f.Many(code, data)
    d.prepare(g.head, n, marker)
    u = d.u
    # The stock fixture couples all three wraps to head==511. Move its one
    # *hardware* indication intact except for the legal sequence generation.
    raw, tag = unpack('<II', u.mem_read(d.rxd, 8))
    dest = r.IND + 8 * g.ind
    if dest != d.rxd:
        u.mem_write(d.rxd, pack('<II', 0, ((g.gen + 3) & 7) << 29))
    u.mem_write(dest, pack('<II', raw, (tag & 0x1fffffff) | g.gen << 29))
    d.in_head, d.gen, d.rxd, d.stage_head = g.ind, g.gen, dest, g.stage
    d.sidx = [(g.stage + j) % NSTAGE for j in range(n)]
    r.put(u, r.IND_IDX, g.ind)
    r.put(u, r.IND_GEN, g.gen, 1)
    r.put(u, r.STAGE_IN, g.stage, 2)
    r.put(u, r.STAGE_OUT, g.stage, 2)
    return d


def retirement(r, d, g, consumed):
    step = int(consumed)
    require((read(d.u, r.IND_IDX, 4), read(d.u, r.IND_GEN, 1)) ==
            ((g.ind + step) % NIND, (g.gen + int(consumed and g.ind == NIND-1)) % 8),
            'Indication cursor/generation differs')
    wanted = [(0, (d.serial << 16) | 0x400), (0x108, g.ind)] if consumed else []
    require([tuple(x[1:]) for x in d.chip] == wanted, 'Wrong indication acknowledgments')


def produce(f, code, data, g, n, marker):
    r = f.r
    d = prepare(f, code, data, g, n, marker)
    empty = d.snapshot()
    shots = tuple(d.execute())
    final = check_publications(n, marker, empty, shots)
    require(d.held == empty and d.snapshot() == final, 'Early DONE or final publication differs')
    retirement(r, d, g, True)
    u = d.u
    require(read(u, d.adt + 7, 1) == 255, 'Address tag not retired')
    require(d.blocks == [r.BANK+3*128, r.BANK+10*128] and d.rawreads ==
            [[r.PRODUCE+0x2ee, r.BANK_NC + (d.blocks[j//5]-r.BANK) + 24*(j%5) + 16, IDS[j]]
             for j in range(n)], 'Wrong physical-record sequence at the 5-record boundary')
    require(d.link == ([[r.PRODUCE+0x3da, d.blocks[0]+0x78, 4, d.blocks[1]]] if n >= 5 else []) and
            d.recycles == [[16382, 2, 3]] + ([[0, 2, 10]] if n > 5 else []), 'Wrong block link/recycle')
    stores = []
    for j, length in enumerate(SPLITS[n]):
        base = r.STAGE + 12 * ((g.stage+j) % NSTAGE)
        # Bits [7:5] count, [4:2] one-based current position, 1 terminal, 0 owner.
        flags = n << 5 | (j+1) << 2 | int(j == n-1) << 1 | 1
        stores.extend(([base+4, 2, TOTAL], [base+6, 2, length], [base, 4, IDS[j]], [base+8, 1, flags]))
    require([w[2:] for w in d.writes if w[0] == 'indication'] == stores, 'Wrong staging stores/flags')
    stage_end = (g.stage+n) % NSTAGE
    require(read(u, r.STAGE_IN, 2) == read(u, r.STAGE_OUT, 2) == stage_end and
            bytes(u.mem_read(r.STAGE, NSTAGE*12)) == (b'\xff'*4 + bytes(5) + GUARD*3)*NSTAGE,
            'Stage cursor did not wrap/clear independently')
    require([v for _, op, off, v in d.io if op == 'w' and off == 0x188] ==
            [(g.head+j+1) % NDESC for j in range(n)] and d.returned == list(IDS[:n]), 'Wrong host credits/returns')
    return empty, shots, final


def stale(f, code, data, g, n, marker, *, address):
    r = f.r
    d = prepare(f, code, data, g, n, marker)
    u = d.u
    if address:
        r.put(u, d.adt+7, (d.serial >> 10)+1, 1)
    else:
        # Only the incoming indication generation changes; packet records are valid.
        r.put(u, d.rxd+4, (read(u, d.rxd+4, 4) & 0x1fffffff) | (((g.gen+1) & 7) << 29))
    spans = ((r.STAGE, NSTAGE*12), (r.PRIMARY, NDESC*12), (r.POOL, 65536),
             (r.FREE_IDS, 32768), (r.RECYCLE, 16384), (r.RINGS[0], NDESC*SLOT))
    def retained():
        return tuple(bytes(u.mem_read(a, z)) for a, z in spans), d.snapshot()
    before, adt = retained(), bytes(u.mem_read(d.adt, 8))
    d.phase, d.hart = 'indication', 0
    require(d.call(r.PRODUCE) == int(not address), 'Unexpected stale indication return')
    retirement(r, d, g, address)
    require(read(u, r.STAGE_IN, 2) == read(u, r.STAGE_OUT, 2) == g.stage and
            read(u, r.DATA+0x1f40, 2) == 8191 and before == retained() and
            not any((d.writes, d.in_calls, d.rawreads, d.link, d.recycles, d.cache_ops, d.io,
                     d.sem, d.publications, d.copies.launches, d.returned, d.shots)),
            'Stale input changed FIFO/host ownership or moved packet bytes')
    require(read(u, d.adt+7, 1) == 255 if address else bytes(u.mem_read(d.adt, 8)) == adt,
            'Wrong address-tag behavior on stale input')
    return dict(kind='address-stale' if address else 'indication-stale', retired=address,
                next_ind=read(u, r.IND_IDX, 4), generation=read(u, r.IND_GEN, 1))


@dataclass(frozen=True)
class Seed:
    regions: tuple
    regs: tuple

    @classmethod
    def capture(cls, l, u):
        regs = (*l.A, l.SP, l.ar.UC_ARM64_REG_SP_EL0, l.ar.UC_ARM64_REG_NZCV)
        return cls(tuple((a, perms, bytes(u.mem_read(a, z-a+1))) for a, z, perms in u.mem_regions()),
                   tuple((k, u.reg_read(k)) for k in regs))

    def clone(self, l):
        u = l.Uc(l.UC_ARCH_ARM64, l.UC_MODE_ARM)
        for a, perms, image in self.regions:
            u.mem_map(a, len(image), perms)
            u.mem_write(a, image)
        for k, v in self.regs:
            u.reg_write(k, v)
        return u


def page_geometry(layout, n):
    base, vmem, shift, stride = layout[:4]
    require((shift, stride) == (12, 64), 'Expected the supplied ARM64 fixture layout')
    vas = tuple(base + 0x41000000 + j*0x9000 + (128*j & 511) for j in range(n))
    pages = tuple(vmem + ((v-base) >> shift)*stride for v in vas)
    require(all((b >> shift) - (a >> shift) == 9 for a, b in zip(vas, vas[1:])), 'Adjacent/aliased backing')
    return vas, pages


def queue(l):
    return l.DEV + 13416 + 19*QSIZE


def entries(l, head, n):
    return tuple(l.ENTRIES + ENTRY*i for i in rx_slots(head, n))


def complete(l, h, g, n, marker, snapshot):
    """Run stock Host.rx; independently sample real helper PCs and guest memory."""
    ctor, handles, calls, returns = l.Uc, [], [], []
    seed = pending = prev = None
    start = h.s['mt76_npu_rx_poll'][0]
    native = {h.native[name][0]: (name, argc, h.native[name][1]) for name, argc in
              (('skb_add_rx_frag_netmem', 6), ('skb_pull', 2))}
    layout = h.layout
    vas, pages = page_geometry(layout, n)
    split = SPLITS[n]
    def watch(u, pc, _size, _):
        nonlocal seed, pending, prev
        reg = lambda k: u.reg_read(l.A[k])
        if pc == start:
            require(seed is None and reg(1) == 1, 'Unexpected poll entry')
            seed = Seed.capture(l, u)
        if pending is not None and pc == pending[1]:
            entry, _, stop = pending
            require(entry <= prev < stop, 'Kernel helper did not execute its own return')
            returns.append((read(u, l.SKB+layout[12], 4), read(u, l.SKB+layout[6], 4), reg(0)))
            pending = None
        if pc in native:
            name, argc, size = native[pc]
            require(pending is None, 'Overlapping fragment/pull helper')
            calls.append((name, tuple(reg(k) for k in range(argc))))
            pending = pc, reg(30), pc+size
        if pc == h.copy['skb_copy_bits'][0]:
            calls.append(('skb_copy_bits', tuple(reg(k) for k in range(4))))
        prev = pc
    def make(*a, **kw):
        u = ctor(*a, **kw)
        handles.append((u, u.hook_add(l.UC_HOOK_CODE, watch)))
        return u
    try:
        with patch.object(l, 'Uc', make):
            row = h.rx(g.head, n, marker, snapshot, n)
    finally:
        for u, hook in handles:
            u.hook_del(hook)
    require(len(handles) == 1 and seed is not None and pending is None, 'Missing complete NAPI witness')
    u = handles[0][0]
    wanted = [('skb_add_rx_frag_netmem', (l.SKB, j-1, pages[j], vas[j]&4095, split[j], BUF))
              for j in range(1, n)]
    wanted += [('skb_pull', (l.SKB, PULL)), ('skb_copy_bits', (l.SKB, 0, l.COPY_OUT, TOTAL-PULL))]
    require(calls == wanted, 'Wrong actual native helper invocations')
    require([r[:2] for r in returns] == [(sum(split[:j+1]), sum(split[1:j+1])) for j in range(1, n)] +
            [(TOTAL-PULL, sum(split[1:]))] and returns[-1][2] == vas[0]+PULL,
            'Fragment helper or pull returned the wrong nonlinear geometry')
    tr = row['traversal']
    want = (TOTAL-PULL, split[0]-PULL, sum(split[1:]), vas[0]+PULL, n-1, layout[10]+BUF*(n-1), 1, 2412, 0)
    want += tuple(x for j in range(1, n) for x in (pages[j], vas[j]&4095, split[j], vas[j]))
    require(unpack('<'+'Q'*len(want), u.mem_read(l.OBS, 8*len(want))) == tuple(tr['typed']) == want and
            read(u, l.SKB+layout[15], 8) == vas[0], 'Wrong actual head or typed skb frag pages')
    out = expected_wire(n, marker)[PULL:]
    require(bytes(u.mem_read(l.COPY_OUT, 4096)) == out + GUARD*(4096-len(out)) and
            tr['sha256'] == sha256(out).hexdigest(), 'Real skb_copy_bits output/guard differs')
    require(bytes(u.mem_read(vas[0], TOTAL)) == snapshot[0][1][:TOTAL] and
            all(bytes(u.mem_read(vas[j], 2048)) == snapshot[j][1] for j in range(1, n)), 'Original backing changed')
    require(row['frontier'] == 'ieee80211_rx_list' and not row['physical'] and
            row['credit'] == [(g.head+n) % NDESC] and row['attached'] == list(range(1, n)) and
            read(u, queue(l)+44, 2) == (g.head+n) % NDESC and read(u, queue(l)+52, 4) == 0 and
            all(read(u, a, 8) == 0 for a in entries(l, g.head, n)), 'Wrong delivery frontier or credit')
    # The linear head has no skb_frag_t. Use the existing typed C observer
    # (s3/s2) to observe its actual struct page, not just derive it from head VA.
    pc, end, sp = h.s['sg_observe'][0], l.radio.l.END, dict(seed.regs)[l.SP]
    for reg, value in ((l.A[0], l.SKB), (l.A[1], l.OBS), (l.A[30], end), (l.SP, sp)):
        u.reg_write(reg, value)
    u.emu_start(pc, end, count=10000)
    require(u.reg_read(l.PC) == end and u.reg_read(l.SP) == sp and
            unpack('<2Q', u.mem_read(l.OBS+16*8, 16)) == pages[:2], 'Typed head/first frag page differs')
    return seed, dict(frontier=row['frontier'], virtual=vas, pages=pages, sha256=sha256(out).hexdigest(),
                      bytes=len(out), fragments=n-1, next_tail=row['credit'][0])


def admission(n, prefix, queued, missing=None):
    """Expected *negative* read/barrier trace from npu.c:72-104."""
    require(n in SPLITS and 0 <= prefix <= n and 0 <= queued <= n and
            (missing is None or 0 <= missing < n), 'Invalid negative control')
    if queued == 0:
        return []
    trace = []
    for j in range(n):
        trace.append(('ctrl', j))
        if j == prefix:
            return trace
        trace.extend((('dmb',), ('info', j)))
        if (j == 0 and queued < n) or j == missing:
            return trace
    raise QualificationError('Negative control would admit a complete packet')


def retained_poll(l, h, seed, g, n, snapshot, prefix, queued, missing=None):
    """Observe only the native first pass, ending at entry to queue refill."""
    want = admission(n, prefix, queued, missing)
    u = seed.clone(l)
    q, ep = queue(l), entries(l, g.head, n)
    vas, pages = page_geometry(h.layout, n)
    ring = {l.RING + SLOT*i: j for j, i in enumerate(rx_slots(g.head, n))}
    require(read(u, q+44, 2) == g.head and read(u, q+52, 4) == n, 'Bad typed queue seed')
    for j, (a, (slot, page)) in enumerate(zip(ring, snapshot)):
        require(read(u, ep[j], 8) == vas[j] and read(u, ep[j]+16, 8) == dma_addr(j) and
                read(u, ep[j]+32, 2) == TOTAL and (slot[0]&1) == int(j < prefix), 'Bad posted seed/snapshot')
        u.mem_write(a, slot)
        u.mem_write(vas[j], page)
    u.mem_write(q+52, pack('<I', queued))
    if missing is not None:
        u.mem_write(ep[missing], bytes(8))
    protect = [(q, QSIZE), (l.ENTRIES, ENTRY*NDESC), (l.RING, NDESC*SLOT), (l.SKB, h.layout[9])]
    protect += [(a, 4096) for a in sorted({v & ~4095 for v in (*vas, *pages)})]
    def memory():
        return tuple(bytes(u.mem_read(a, z)) for a, z in protect)
    before, trace, front = memory(), [], []
    start, size = h.s['mt76_npu_rx_poll']
    fill = h.s['mt76_npu_fill_rx_queue'][0]
    forbidden = set(h.services) | {a for a, _ in h.native.values()} | {h.s['mt7996_queue_rx_skb'][0]}
    def step(vm, pc, _size, _):
        if pc == fill:
            front.append(pc)
            vm.emu_stop()
        require(pc not in forbidden, f'Partial poll entered data/service code at {pc:#x}')
        if start <= pc < start+size and read(vm, pc, 4) == 0xd50331bf:
            trace.append(('dmb',))
    def desc(_vm, _op, a, z, _value, _):
        base, off = a - (a-l.RING) % SLOT, (a-l.RING) % SLOT
        require(z == 4 and base in ring and off in (0, 4), 'Unexpected descriptor read')
        trace.append(('info' if off else 'ctrl', ring[base]))
    def write(_vm, _op, a, _z, _value, _):
        raise QualificationError(f'Partial poll wrote a protected byte at {a:#x}')
    hooks = [u.hook_add(l.UC_HOOK_CODE, step),
             u.hook_add(l.UC_HOOK_MEM_READ, desc, begin=l.RING, end=l.RING+NDESC*SLOT-1)]
    hooks.extend(u.hook_add(l.UC_HOOK_MEM_WRITE, write, begin=a, end=a+z-1) for a, z in protect)
    try:
        u.emu_start(start, l.radio.l.END, count=70000)
    finally:
        for hook in hooks:
            u.hook_del(hook)
    require(front == [fill] and trace == want and memory() == before,
            f'Retention/frontier differs at prefix={prefix}, queued={queued}, missing={missing}: {trace}')
    return dict(prefix=prefix, queued=queued, missing=missing, frontier='mt76_npu_fill_rx_queue', trace=trace,
                retained=tuple(read(u, a, 8) for a in ep))


def controls(l, h, seed, g, n, marker, empty, shots, final):
    cases = [(0, n, None, empty)] + [(k, n, None, shots[k-1]) for k in range(1, n)]
    cases += [(n, k, None, final) for k in range(n)] + [(n, n, k, final) for k in range(n)]
    out = []
    for prefix, posted, missing, snap in cases:
        obs = retained_poll(l, h, seed, g, n, snap, prefix, posted, missing)
        # Differential comparison at all three control kinds expressible in stock Host.rx.
        if prefix == n-1 or posted == n-1 or missing == n-1:
            row = h.rx(g.head, n, marker, snap, prefix, short=posted < n, missing=missing is not None)
            reads = [[j, 4 if kind == 'info' else 0] for kind, j in (t for t in obs['trace'] if len(t) == 2)]
            require(row['frontier'] == obs['frontier'] and row['reads'] == reads and
                    row['events'].count(['dmb']) == obs['trace'].count(('dmb',)) and
                    row['traversal'] is None and not row['credit'] and not row['attached'], 'Stock/clone divergence')
        out.append(obs)
    return out


def qualify(code, data, host, *, trials=None):
    """Return JSON-compatible witnesses. No device, IRQ, drain or acceptance evidence."""
    import many_fifo as f
    import many_linux as l
    report = []
    for g, n, marker in matrix() if trials is None else trials:
        try:
            empty, shots, final = produce(f, code, data, g, n, marker)
            seed, skb = complete(l, host, g, n, marker, final)
            negatives = controls(l, host, seed, g, n, marker, empty, shots, final)
            old = [stale(f, code, data, g, n, marker, address=a) for a in (False, True)] if n == 7 else []
        except Exception as exc:
            raise QualificationError(f'{g.name} head={g.head} n={n} marker={marker}: {exc}') from exc
        report.append(dict(case=g.name, head=g.head, stage=g.stage, indication=g.ind, n=n, marker=marker,
                           wraps=g.wraps(n), skb=skb, controls=negatives, stale=old))
    return dict(trials=report, physical=False, irq_injected=False, mac80211_acceptance=False)

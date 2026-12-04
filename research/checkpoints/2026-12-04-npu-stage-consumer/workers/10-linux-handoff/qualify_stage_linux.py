#!/usr/bin/env python3
"""Offline RV32 staging -> ARM64 Linux qualification. Run sequentially.

Use the project's stage_guest, many_fifo, many_linux and qualify_many modules.
Pass stage_build.published(tmp)[0][0] and [0][2] (selected/consumer live
pairs from the same publication), and an already built many_linux.Host.
This module makes no builds or file outputs. See test_qualify_stage_linux.py.
"""
from copy import deepcopy
from hashlib import sha256
from struct import pack
from types import SimpleNamespace

BASE = 0x84000000
SITE, BRIDGE, RESUME, STOP = 0x8400e51e, 0x84054b00, 0x8400e636, 0x8400e4cc
SCHED, FIRST_RA, RETRY_RA = 0x8400f8be, 0x8400e6fe, 0x8400e7de
BUDGET, STATS_PTR, RXIDX = 0x3e9021f0, 0x3e901f18, 0x188
EMPTY = b'\xff'*4 + bytes(5) + b'\xa5'*3
STARTS = (('plain', 37, 17, 31, 3), ('ind-only', 37, 17, 1535, 7),
          ('stage-only', 37, 127, 31, 3), ('host-only', 511, 17, 31, 3),
          ('all', 511, 127, 1535, 7))


class HandoffError(AssertionError):
    pass


def need(ok, why):
    if not ok:
        raise HandoffError(why)


def matrix():
    return [(g, n, m, busy) for n in (2, 5, 7) for g in STARTS
            for m in (0, 1) for busy in (False, True)]


def redirect():
    off = BRIDGE - SITE
    return pack('<I', ((off & 0x100000) << 11) | ((off & 0x7fe) << 20) |
                ((off & 0x800) << 9) | (off & 0xff000) | 0x6f)


def _pairs(f, selected, new):
    for name, pair in (('selected', selected), ('new', new)):
        need(isinstance(pair, (tuple, list)) and len(pair) == 2 and
             all(isinstance(b, bytes) and b for b in pair), name + ': expected CODE/DATA bytes')
    pin = f.get(f.INGRESS/'PAIR.json')['build']['selected']
    need(tuple(map(f.digest, selected)) == (pin['code'], pin['published_data']),
         'Expected the selected live pair, not a raw or intermediate pair')
    s = SITE - BASE
    need(selected[0][s:s+4] != redirect() == new[0][s:s+4] and
         len(new[0]) >= BRIDGE-BASE+4, 'Expected the new staging JAL and body')
    # Consumer independently admits the corresponding runtime CODE/DATA on construction.


def _native(api, f, q, pair, g, n, marker, busy, candidate):
    from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ

    r = f.r
    # Reuse the proven hardware-indication relocation and empty-cursor setup.
    # The constructor/prepare target is Consumer, not the earlier Many.execute.
    d = q.prepare(SimpleNamespace(r=r, Many=api.Consumer), *pair, g, n, marker)
    u = d.u
    ids, split = q.IDS[:n], q.SPLITS[n]

    def mem(a, z): return bytes(u.mem_read(a, z))
    def rd(a, z=4): return r.rd(u, a, z)
    def reg(k): return u.reg_read(r.R[k]) & 0xffffffff
    def fifo(): return mem(r.STAGE, 12*q.NSTAGE)
    def snap(): return tuple((bytes(s), bytes(p)) for s, p in d.snapshot())
    def writes(): return tuple((off, v) for _, op, off, v in d.io if op == 'w')
    def free_ids(): return tuple(rd(r.FREE_IDS+2*((0x3fff+j)%0x4000), 2) for j in range(n))

    empty = snap()
    need(fifo() == EMPTY*q.NSTAGE and all(not s[0]&1 and p == b'\xa5'*2048 for s, p in empty),
         'Owned staging record or packet host slot at setup')
    need(api.indicate(d) == 0 and snap() == empty and not any((d.copies.launches, d.sem, d.io, d.returned)),
         'Public indication failed or also consumed/published')
    q.retirement(r, d, g, True)
    need(tuple(tuple(x[1:]) for x in d.rawreads) == tuple(
         (r.BANK_NC + d.blocks[j//5]-r.BANK + 24*(j%5)+16, ids[j]) for j in range(n)) and
         [x[1:] for x in d.link] == ([[d.blocks[0]+0x78, 4, d.blocks[1]]] if n >= 5 else []) and
         d.recycles == [[16382, 2, 3]] + ([[0, 2, 10]] if n > 5 else []), 'Wrong native record/link/recycle')
    flags = [n<<5 | (j+1)<<2 | int(j==n-1)<<1 | 1 for j in range(n)]
    staged = [pack('<IHHB3s', ids[j], q.TOTAL, split[j], flags[j], b'\xa5'*3) for j in range(n)]
    stage_end = (g.stage+n) % q.NSTAGE
    need(d.snapshot_empty_stage() == staged and (rd(r.STAGE_IN, 2), rd(r.STAGE_OUT, 2)) == (stage_end, g.stage),
         'No matching native staging enqueue on this guest')

    r.put(u, BUDGET, 1, 2)  # Same legal, nonzero retry allowance in both modes.
    stats = rd(STATS_PTR)
    def counters(): return tuple(rd(stats+off) for off in (0x88, 0xbc, 0xc0))
    start_stats = counters()
    words = [((((r.POOL+2048*ids[j]) & 0x3fffffff) | 0x80000000)+128,
              q.TOTAL, 0, 0, 0, flags[j]>>2, split[j], int(j==n-1),
              (q.TOTAL<<3)|1 if j == 0 else 0x00140006+j) for j in range(n)]

    # Only the LAST fragment sees backpressure. Its scheduler lookahead is
    # outside this packet, including at wrap. Do not pre-own any fixture slot.
    last = (g.head+n-1) % q.NDESC
    look_idx = (last+2) % q.NDESC
    look = r.RINGS[0]+24*look_idx
    saved = mem(look, 1)
    need(look_idx not in q.rx_slots(g.head, n) and not saved[0]&1, 'Bad busy stimulus address')
    pulse = ((RXIDX, (last-1)%q.NDESC), (RXIDX, last))
    shots, calls, path = [], [], []
    pending = blocked = sp = None

    def failure_state():
        return (fifo(), rd(r.STAGE_OUT, 2), free_ids(), tuple(d.returned),
                deepcopy(d.copies.launches), len(d.copies.completed), len(d.slots), len(d.sem))

    def look_read(_u, _op, _a, _z, _v, _):
        if pending is not None:
            pending[3].append(rd(look, 1)&1)

    def step(_u, pc, size, _):
        nonlocal pending, blocked, sp
        if pc in (SITE, BRIDGE, RESUME):
            if pc == SITE:
                need(not path, 'Reentered staging slice')
                sp = reg(2)
            need(sp == reg(2) and rd(sp+0x30) == 1 and
                 mem(pc, size) == pair[0][pc-BASE:pc-BASE+size], 'Wrong executed bridge or caller stack/work')
            path.append(pc)
        if pending is not None and pc == pending[0]:
            ra, j, kind, seen, before = pending
            ret, cut = reg(10), snap()  # At the actual caller, after scheduler stores retired.
            if kind == 'busy':
                state, iow = before
                need(ret == 0xffffffff and seen and all(seen) and mem(look, 1)[0]&1 and
                     cut == shots[-1] and failure_state() == state and writes()[iow:] == pulse,
                     'Busy did not return -1 with the native kick and unchanged publication/source')
                blocked = cut
                u.mem_write(look, saved)  # The modeled owner releases only after the observed return.
            else:
                need(ret == 0 and tuple(d.returned) == ids[:j] and len(d.copies.completed) == j+1,
                     'No successful native publish before disposition')
                if kind == 'retry':
                    need(seen and not any(seen), 'Retry did not read the released lookahead')
                shots.append(cut)
            calls.append((ra, -1 if ret == 0xffffffff else ret))
            pending = None
        if pc == SCHED:
            j, ra = len(shots), reg(1)
            need(pending is None and j < n and path == ([SITE, BRIDGE] if candidate else [SITE]),
                 'Unexpected scheduler entry')
            kind = ('busy' if blocked is None else 'retry') if busy and j == n-1 else 'first'
            need((BRIDGE < ra < BASE+len(pair[0]) if candidate else
                  ra == (RETRY_RA if kind == 'retry' else FIRST_RA)) and
                 tuple(reg(k) for k in range(10, 18))+(rd(reg(2)),) == words[j] and
                 rd(r.STAGE_OUT, 2) == g.stage and
                 mem(r.STAGE+12*((g.stage+j)%q.NSTAGE), 12) == staged[j], 'Wrong caller, retry ABI or live source')
            pending = (ra, j, kind, [], (failure_state(), len(writes())) if kind == 'busy' else None)
            if kind == 'busy':
                need(mem(look, 1) == saved, 'Lookahead was already owned')
                u.mem_write(look, bytes([saved[0]|1]))

    ranges = ((SITE, 0x8400e7f0), (SCHED, SCHED),
              (BRIDGE, BASE+len(pair[0])-1 if candidate else BRIDGE))
    hooks = [u.hook_add(UC_HOOK_CODE, step, begin=a, end=b) for a, b in ranges]
    hooks.append(u.hook_add(UC_HOOK_MEM_READ, look_read, begin=look, end=look))
    try:
        api.iterate(d, hart=3, work=1, limit=400_000)
    finally:
        for h in hooks:
            u.hook_del(h)
    need(u.reg_read(r.PC) == STOP and pending is None, 'Iteration did not return; not busy evidence')
    need(path == ([SITE, BRIDGE, RESUME] if candidate else [SITE]) and reg(2) == sp and rd(sp+0x30) == 1,
         'Wrong bridge execution or continuation')
    want_writes = tuple((RXIDX, (g.head+j+1)%q.NDESC) for j in range(n))
    if busy:
        want_writes = want_writes[:-1] + pulse + want_writes[-1:]
    need((blocked is not None) == busy and mem(look, 1) == saved and writes() == want_writes and
         len(d.calls15) == len(calls) == n+int(busy), 'Busy/retry or native index sequence differs')
    need(tuple(map(tuple, d.copies.completed)) == tuple((w[0], q.dma_addr(j), split[j]) for j, w in enumerate(words)) and
         tuple(d.returned) == free_ids() == ids and fifo() == EMPTY*q.NSTAGE and
         rd(r.STAGE_OUT, 2) == rd(r.STAGE_IN, 2) == stage_end and
         tuple((a-b)&0xffffffff for a, b in zip(counters(), start_stats)) == (int(busy), n, n),
         'Wrong GDMA, real free, final cursor or accounting')
    final = q.check_publications(n, marker, empty, shots)
    need(d.held is not None and tuple(d.held) == empty and tuple(map(tuple, d.shots)) == tuple(shots) and
         snap() == final, 'Early DONE, real source-return cuts or final readback differ')
    return (empty, tuple(d.held), tuple(shots), blocked), dict(
        path=tuple(path), returns=calls, index_writes=writes(), busy_slot=look_idx if busy else None)


def run(selected_pair, new_pair, host):
    """Compare admitted live pairs. Return observations or raise on the first mismatch."""
    import stage_guest as api
    import many_fifo as f
    import many_linux as l
    import qualify_many as q

    _pairs(f, selected_pair, new_pair)
    need(isinstance(host, l.Host), 'Supply an already built many_linux.Host')
    pairs = (('selected', selected_pair), ('new', new_pair))
    rows = []
    for start, n, marker, busy in matrix():
        g = q.Start(*start)
        context = f'{g.name} n={n} marker={marker} busy={busy}'
        observations = {}
        for name, pair in pairs:
            try:
                cuts, native = _native(api, f, q, pair, g, n, marker, busy, name == 'new')
                empty, held, shots, blocked = cuts
                seed, skb = q.complete(l, host, g, n, marker, shots[-1])
                prefixes = (held,) + shots[:-1]
                if busy:  # Replay the actual post-failure cut, not a manufactured prefix.
                    prefixes = prefixes[:-1] + (blocked,)
                retained = [q.retained_poll(l, host, seed, g, n, cut, k, n)
                            for k, cut in enumerate(prefixes)]
                observations[name] = cuts, skb, retained, native
            except Exception as exc:
                raise HandoffError(f'{name} {context}: {exc}') from exc
        old, new = observations['selected'], observations['new']
        need(old[0] == new[0], context + ': native descriptor/page cuts differ')
        need(old[1:3] == new[1:3], context + ': Linux copy or retention differs')
        digest = sha256(b''.join(s+p for cut in (empty, held, *shots) for s, p in cut)).hexdigest()
        rows.append(dict(case=g.name, head=g.head, stage=g.stage, indication=g.ind, generation=g.gen,
                         wraps=g.wraps(n), n=n, marker=marker, busy=busy, publications_sha256=digest,
                         native={k: v[3] for k, v in observations.items()}, skb=new[1], retained=new[2]))
    return dict(cohorts={name: dict(code=sha256(code).hexdigest(), published_data=sha256(data).hexdigest())
                         for name, (code, data) in pairs}, linux=host.identity, trials=rows,
                physical=False, irq_injected=False, mac80211_acceptance=False,
                drain_observed=False, installable=False)

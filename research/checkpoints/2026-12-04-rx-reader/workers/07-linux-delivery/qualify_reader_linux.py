"""Offline Linux qualification of the composed reader, not another producer.

Put rx-reader, npu-api-workers, and workers/11-seven-fragment-linux on the
import path. With pairs from reader_build.published(tmp) and an already built
many_linux.Host, call run(pairs[0], pairs[2], host). No builds, file outputs or
device access here. Use python -B to suppress interpreter bytecode caches.
Run sequentially: the RV32 call tap and qualify_many.complete's Uc tap are
scoped, process-global hooks. Neither replaces guest instructions.
"""
from hashlib import sha256
from unittest.mock import patch

_PUBLIC, _BODY, _BASE = 0x8400C284, 0x84054400, 0x84000000
_SITE = _PUBLIC - _BASE
_REDIRECT = bytes.fromhex('6f80c417')  # jal x0, 0x84054400 at 0x8400c284


class ReaderLinuxError(AssertionError):
    pass


def _require(ok, message):
    if not ok:
        raise ReaderLinuxError(message)


def _validate_pairs(selected, reader):
    for name, pair in (('selected', selected), ('reader', reader)):
        _require(isinstance(pair, (tuple, list)) and len(pair) == 2 and
                 all(isinstance(b, bytes) and b for b in pair), f'{name}: expected (CODE, DATA) bytes')
    _require(selected[0] != reader[0], 'selected and reader use the same CODE')
    _require(selected[0][_SITE:_SITE+4] != _REDIRECT and
             reader[0][_SITE:_SITE+4] == _REDIRECT and len(reader[0]) >= _BODY-_BASE+4,
             'expected selected CODE and composed reader CODE in that order')


def _trials(q):
    # The stock RV32 fixture couples the indication/stage/host wraps to 511.
    starts = (q.Start('plain', 37, 17, 31, 3), q.Start('wrapped', 511, 127, 1535, 7))
    return ((g, n, m) for n in (2, 5, 6, 7) for g in starts for m in (0, 1))


def _block_edge(f, d, n, reader):
    r = f.r
    blocks = tuple(r.BANK+128*i for i in f.BLOCK_INDEX)
    reads = tuple(tuple(row[1:]) for row in d.rawreads)
    links = tuple(tuple(row[1:]) for row in d.link)
    credits = tuple(tuple(row) for row in d.recycles)
    cursor = r.rd(d.u, r.DATA+0x1f40, 2)
    want_reads = tuple((r.BANK_NC + blocks[j//5]-r.BANK + 24*(j%5)+16, f.IDS[j])
                       for j in range(n))
    _require(tuple(d.blocks) == blocks and reads == want_reads, 'wrong native block/ID sequence')
    want_link = ((blocks[0]+0x78, 4, blocks[1]),) if n >= 5 else ()
    # A full block is posted and its link is read even without a sixth record.
    _require(links == want_link, 'wrong native block link')
    _require(credits == ((16382, 2, 3),) + (((0, 2, 10),) if n > 5 else ()) and
             cursor == int(n > 5), 'wrong native block credit at the five-record edge')
    return dict(record_reads=reads, link_reads=links, recycle_writes=credits, recycle_cursor=cursor)


def _native_cuts(publish, f, q, pair, g, n, marker, reader):
    """Bind the public results to this one Guest, including its real RV32 cuts."""
    r = f.r
    init0, call0 = r.Guest.__init__, r.Guest.call
    guest = baseline = native = edge = None

    def init(d, code, data):
        nonlocal guest
        _require(guest is None and code == pair[0] and data == pair[1], 'wrong RV32 guest inputs')
        guest = d
        init0(d, code, data)

    def call(d, pc, *args, **kwargs):
        nonlocal baseline, native, edge
        if pc == r.PRODUCE:
            _require(d is guest and baseline is None and (d.phase, d.hart) == ('indication', 0) and
                     (d.head, d.n, d.marker, d.stage_head, d.in_head, d.gen) ==
                     (g.head, n, marker, g.stage, g.ind, g.gen), 'wrong native indication fixture')
            baseline = d.snapshot()
            hits = []
            hook = d.u.hook_add(r.UC_HOOK_CODE, lambda _u, a, _s, _d: hits.append(a),
                                begin=_BODY, end=_BODY)
            try:
                ret = call0(d, pc, *args, **kwargs)
            finally:
                d.u.hook_del(hook)
            _require(ret == 0 and hits == ([_BODY] if reader else []) and d.snapshot() == baseline,
                     'wrong reader body execution or host publication during indication')
            u = d.u
            _require((r.rd(u, r.IND_IDX), r.rd(u, r.IND_GEN, 1)) ==
                     ((g.ind+1) % q.NIND, (g.gen+int(g.ind == q.NIND-1)) % 8),
                     'wrong native indication wrap')
            edge = _block_edge(f, d, n, reader)
            return ret
        if pc == r.BLOCK:
            _require(d is guest and edge is not None and native is None and
                     (d.phase, d.hart) == ('staging', 3) and d.snapshot() == baseline and
                     d.held is None and not d.shots, 'staging input prefilled or not from this indication')
            ret = call0(d, pc, *args, **kwargs)
            stage_end = (g.stage+n) % q.NSTAGE
            _require(r.rd(d.u, r.STAGE_IN, 2) == r.rd(d.u, r.STAGE_OUT, 2) == stage_end and
                     len(d.copies.completed) == n and tuple(d.returned) == f.IDS[:n],
                     'wrong native staging wrap, copy or return')
            native = d.held, tuple(d.shots), d.snapshot()
            return ret
        return call0(d, pc, *args, **kwargs)

    with patch.object(r.Guest, '__init__', init), patch.object(r.Guest, 'call', call):
        empty, held, shots = publish(pair[0], pair[1], g.head, n, marker)
    _require(native is not None, 'no witnessed native indication and staging calls')
    _require(empty == baseline == held == native[0] and len(shots) == n and
             tuple(shots) == native[1] and tuple(shots[-1]) == native[2],
             'published cuts differ from the native empty, early-DONE or source-return cuts')
    return empty, held, shots, edge


def run(selected_pair, reader_pair, host):
    """Require equal raw cuts and real Linux witnesses for the two live pairs."""
    _validate_pairs(selected_pair, reader_pair)
    import many_fifo as f
    import many_linux as l
    import qualify_many as q
    from reader_guest import publications

    _require(isinstance(host, l.Host), 'supply an already built many_linux.Host')
    pairs = (('selected', selected_pair), ('reader', reader_pair))
    rows = []
    for g, n, marker in _trials(q):
        context = f'{g.name} head={g.head} n={n} marker={marker}'
        seen = {}
        for name, pair in pairs:
            try:
                empty, held, shots, edge = _native_cuts(publications, f, q, pair, g, n, marker,
                                                        reader=(name == 'reader'))
                final = q.check_publications(n, marker, empty, shots)
                seed, skb = q.complete(l, host, g, n, marker, final)
                # Use the actual early-DONE cut for the zero-owner replay.
                controls = q.controls(l, host, seed, g, n, marker, held, shots, final)
                _require(len(controls) == 3*n, 'incomplete retention matrix')
                seen[name] = (empty, held, tuple(shots)), skb, controls, edge
            except Exception as exc:
                raise ReaderLinuxError(f'{name} {context}: {exc}') from exc
        old, new = seen['selected'], seen['reader']
        _require(old[0] == new[0], f'{context}: selected/reader raw publications differ')
        _require(old[1:3] == new[1:3], f'{context}: selected/reader Linux witnesses differ')
        rows.append(dict(case=g.name, head=g.head, stage=g.stage, indication=g.ind, n=n, marker=marker,
                         wraps=g.wraps(n), skb=new[1], controls=new[2],
                         block_edge={name: obs[3] for name, obs in seen.items()}))
    cohorts = {name: dict(code=sha256(pair[0]).hexdigest(), published_data=sha256(pair[1]).hexdigest(),
                         completed=len(rows), retention=sum(len(row['controls']) for row in rows))
               for name, pair in pairs}
    return dict(cohorts=cohorts, linux=host.identity, trials=rows, physical=False,
                irq_injected=False, mac80211_acceptance=False, drain_observed=False, installable=False)

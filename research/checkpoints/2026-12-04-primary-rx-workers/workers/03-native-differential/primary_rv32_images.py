"""Admit checked loader views, then expose only the text used by the leaf fixture."""
from dataclasses import dataclass, field, replace
from hashlib import sha256
import json
from pathlib import Path

from primary_rv32_cases import HarnessError, U32, need

# Virtual CODE base/layout: s3, s7. Native addresses/boundaries: s8.
CODE_BASE = 0x84000000
NATIVE_ENTRY, NATIVE_END = 0x8400A3F6, 0x8400A5FA
NATIVE_EPILOGUE, NATIVE_RET = 0x8400A4FA, 0x8400A516
NATIVE_REFUSE, NATIVE_DROP1 = 0x8400A5B2, 0x8400A5E4
DEFER_SITE, DEFER_TAIL = 0x8400A5B6, 0x840528BC
TAIL_JUMP = DEFER_TAIL + 4
TAIL_BYTES = bytes.fromhex('63940c006f70bbc383270d006f703bcf')  # s1
PUBLISH, FREE = 0x8400F8BE, 0x84004D0E
NATIVE_JALS = {PUBLISH: 0x8400A570, FREE: 0x8400A58C}
BODY_ENTRY, BODY_LIMIT = 0x84055200, 0x84056000
# s3 checks this preimage in the staged parent, which retains selected primary RX.
ROUTINE_PIN = '7bf324e1f768330910bd31936686b70d5f9f3ea9f2f47d7372e174577cafbec6'
# Independent original stage pins (s13), not candidate pins and not raw DATA.
STAGE_CODE_PIN = 'bbc22f7d427f8503bbfbe7013500ed22992658b7cdc8b442d4878b6aa4e093ad'
STAGE_LIVE_PIN = '700feb335103c7e7029cc544986cc22b540d7f805141a7531ecf0140a0253c8a'


def digest(blob):
    return sha256(blob).hexdigest()


def at(code, address, size):
    off = address - CODE_BASE
    need(0 <= off <= off + size <= len(code), f'CODE missing range {address:#010x}/{size}')
    return code[off:off + size]


def jal_at(pc, insn):
    """Decode a four-byte RV32 JAL as (rd, absolute target), or None."""
    w = int.from_bytes(insn, 'little')
    if len(insn) != 4 or w & 0x7F != 0x6F:
        return None
    imm = ((w >> 31) << 20 | ((w >> 12) & 0xFF) << 12 |
           ((w >> 20) & 1) << 11 | ((w >> 21) & 0x3FF) << 1)
    if imm & (1 << 20):
        imm -= 1 << 21
    return (w >> 7) & 31, (pc + imm) & U32


@dataclass(frozen=True)
class Text:
    base: int
    data: bytes

    @property
    def end(self):
        return self.base + len(self.data)

    def contains(self, pc):
        return self.base <= pc < self.end


@dataclass(frozen=True)
class _Image:
    kind: str
    entry: int
    text: tuple[Text, ...]
    code_sha256: str
    runtime_sha256: str | None = None
    view: str = 'unit probe'
    receipt_sha256: str | None = None
    body: Text | None = None
    defer_jump: int | None = None
    _insns: dict = field(init=False, repr=False, compare=False)

    def __post_init__(self):
        insns, end = {}, 0
        for span in sorted(self.text, key=lambda s: s.base):
            need(end <= span.base < span.end <= 1 << 32 and not (span.base | span.end) & 1,
                 f'invalid or overlapping text at {span.base:#010x}')
            pc = span.base
            while pc < span.end:
                i = pc - span.base
                low = span.data[i]
                n = 2 if low & 3 != 3 else 4
                need(low & 31 != 31 and pc + n <= span.end,
                     f'invalid RV32 instruction extent at {pc:#010x}')
                insns[pc] = span.data[i:i + n]
                pc += n
            end = span.end
        need(self.entry in insns, 'no instruction at public entry')
        object.__setattr__(self, '_insns', insns)

    def insn(self, pc):
        return self._insns.get(pc, b'')

    def in_body(self, pc):
        return pc is not None and self.body is not None and self.body.contains(pc) and bool(self.insn(pc))

    def caller_pc(self, pc):
        if self.kind == 'candidate':
            return self.in_body(pc)
        return bool(self.insn(pc)) and (self.kind == 'probe' or NATIVE_ENTRY <= pc < NATIVE_END)


def _pair(pair, name):
    need(isinstance(pair, (tuple, list)) and len(pair) == 2 and
         all(isinstance(b, (bytes, bytearray, memoryview)) for b in pair),
         f'invalid {name} CODE/runtime DATA shape')
    return tuple(bytes(b) for b in pair)


def _native(pair, view, receipt_sha256=None):
    code, live = pair
    routine = at(code, NATIVE_ENTRY, NATIVE_END - NATIVE_ENTRY)
    tail = at(code, DEFER_TAIL, len(TAIL_BYTES))
    need(digest(routine) == ROUTINE_PIN and routine[:4] == bytes.fromhex('5d7166d2'),
         'selected primary routine preimage mismatch')
    need(tail == TAIL_BYTES and jal_at(DEFER_SITE, at(code, DEFER_SITE, 4)) == (0, DEFER_TAIL) and
         jal_at(TAIL_JUMP, at(code, TAIL_JUMP, 4)) == (0, NATIVE_EPILOGUE),
         'not the selected defer site and low 16-byte tail')
    need(at(code, NATIVE_RET - 2, 4) == bytes.fromhex('61618280') and
         all(jal_at(site, at(code, site, 4)) == (1, dest) for dest, site in NATIVE_JALS.items()),
         'selected primary leaf/return anchors mismatch')
    return _Image('native', NATIVE_ENTRY, (Text(NATIVE_ENTRY, routine), Text(DEFER_TAIL, tail)),
                  digest(code), digest(live), view, receipt_sha256)


def native_from_pair(code, live_data):
    """Admit only the independently pinned checked **stage** pair (s13)."""
    pair = _pair((code, live_data), 'stage')
    need(digest(pair[0]) == STAGE_CODE_PIN, 'unrecognized staged CODE SHA-256')
    need(digest(pair[1]) == STAGE_LIVE_PIN, 'unrecognized staged runtime DATA SHA-256')
    return _native(pair, 'checked stage view (selected primary bytes)')


def _checked_stage(cache):
    try:
        from stage_views import inputs
        views = inputs(cache=cache)
        need(len(views) == 3, 'expected three checked stage_views pairs')
        selected = _pair(views[0], 'selected')
        stage = _pair(views[2], 'stage')
        anchored = native_from_pair(*stage)
        native = _native(selected, 'selected via stage_views')
        need(anchored.text == native.text, 'selected and pinned stage primary slices differ')
    except HarnessError:
        raise
    except Exception as exc:
        raise HarnessError(f'cannot obtain offline checked stage_views inputs: {exc}') from exc
    return native, selected, stage


def load_native(cache=None):
    """Use the checked selected loader view, cross-checked with the pinned stage view."""
    native, _, _ = _checked_stage(cache)
    return native


def _published_pins(proof, pairs):
    rows = proof['loader']['rows']
    need(len(pairs) == 2, 'expected selected and primary published pairs')
    for name, pair in zip(('parent', 'candidate'), pairs, strict=True):
        row = rows[name]
        need(tuple(map(digest, pair)) == (row['copied'], row['runtime_data']),
             f'{name} CODE/runtime DATA not bound to trusted PRIMARY_PAIR.json')


def _required_defer_jump(image):
    body = image.body
    jumps = [pc for pc in range(body.base, body.end, 2)
             if jal_at(pc, image.insn(pc)) == (0, DEFER_SITE)]
    need(len(jumps) == 1, 'no unique in-body JAL x0 to the actual selected defer site')
    return jumps[0]


def _candidate(pair, selected, proof, receipt_sha256, stage=None):
    code, live = pair
    build = proof['build']
    size = build['body_bytes']
    need((build['site'], build['entry']) == (NATIVE_ENTRY, BODY_ENTRY) and
         type(size) is int and 0 < size <= BODY_LIMIT - BODY_ENTRY,
         'invalid primary entry/body extent in receipt')
    need(build['code'] == digest(code) and build['production_selected'] is False and
         build['parent_code'] == STAGE_CODE_PIN and
         (build['original_bytes'], build['original_sha256']) == (NATIVE_END - NATIVE_ENTRY, ROUTINE_PIN),
         'wrong primary build or stage/preimage identity')
    helpers = build['helpers']
    need(helpers['rxp_publish'] == PUBLISH and helpers['rxp_free'] == FREE and
         helpers.get('rxp_defer_site', DEFER_SITE) == DEFER_SITE, 'wrong linked helper identities')
    hook = at(code, NATIVE_ENTRY, 4)
    body = at(code, BODY_ENTRY, size)
    need(hook.hex() == build['hook'] and jal_at(NATIVE_ENTRY, hook) == (0, BODY_ENTRY),
         'primary public entry is not the linked no-link JAL')
    need(digest(body) == build['body_sha256'], 'primary body digest mismatch')
    after_hook = NATIVE_ENTRY + 4
    need(at(code, after_hook, NATIVE_END - after_hook) ==
         at(selected, after_hook, NATIVE_END - after_hook) and
         at(code, DEFER_TAIL, len(TAIL_BYTES)) == at(selected, DEFER_TAIL, len(TAIL_BYTES)),
         'primary candidate modified selected defer site, tail, or original post-entry text')
    if stage is not None:
        s, o = NATIVE_ENTRY - CODE_BASE, BODY_ENTRY - CODE_BASE
        need(at(stage, BODY_ENTRY, size) == bytes(size) and
             code == stage[:s] + hook + stage[s + 4:o] + body + stage[o + size:],
             'primary CODE differs from pinned stage outside the entry/body overlay')

    # Never make the native drop/cleanup body executable in the candidate.
    body_text = Text(BODY_ENTRY, body)
    epilogue = at(code, NATIVE_EPILOGUE, NATIVE_RET + 2 - NATIVE_EPILOGUE)
    site = at(code, DEFER_SITE, 4)
    tail = at(code, DEFER_TAIL, len(TAIL_BYTES))
    spans = (Text(NATIVE_ENTRY, hook), Text(NATIVE_EPILOGUE, epilogue), Text(DEFER_SITE, site),
             Text(DEFER_TAIL, tail), body_text)
    image = _Image('candidate', NATIVE_ENTRY, spans, digest(code), digest(live),
                   'primary via primary_views', receipt_sha256, body_text)
    return replace(image, defer_jump=_required_defer_jump(image))


def load_primary(cache=None, *, stage_cache=None):
    """Return (selected, candidate) from checked primary views and the project receipt.

    The receipt is trusted local project evidence, never read from the cache.
    An optional stage cache also checks the selected pair and the full CODE overlay.
    """
    try:
        import primary_views
        path = Path(primary_views.HERE) / 'PRIMARY_PAIR.json'
        receipt = path.read_bytes()
        proof = json.loads(receipt)
        views = primary_views.inputs(cache=cache)
        need(receipt == path.read_bytes(), 'PRIMARY_PAIR.json changed during admission')
        pairs = tuple(_pair(p, 'primary_views') for p in views)
        _published_pins(proof, pairs)
        baseline, candidate = pairs
        pin = digest(receipt)
        native = _native(baseline, 'selected via primary_views', pin)
        stage = None
        if stage_cache is not None:
            _, independent_selected, checked_stage = _checked_stage(stage_cache)
            need(baseline == independent_selected, 'selected pairs from primary/stage views differ')
            stage = checked_stage[0]
        return native, _candidate(candidate, baseline[0], proof, pin, stage)
    except HarnessError:
        raise
    except Exception as exc:
        raise HarnessError(f'cannot obtain receipt-bound primary_views inputs: {exc}') from exc

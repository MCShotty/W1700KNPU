"""Receipt and minimal RV32IMAC observation decoder (stdlib only)."""
from dataclasses import dataclass
from hashlib import sha256

from primary_linux_checks import need

CODE, PUBLIC, PUBLIC_END = 0x84000000, 0x8400a3f6, 0x8400a5fa
NAMES = ('selected', 'primary')
HELPERS = {'rxp_publish': 0x8400f8be, 'rxp_free': 0x84004d0e}
# PRIMARY_PAIR.json loader.rows.{parent,candidate}: copied CODE, published DATA.
PINS = (
    ('3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b',
     '63629ad618cbadad12e7a83d1d10be31574d211f0e370224a3057191c44ab0d6'),
    ('9abef96dc13eb115d31989f3c363b54bae2d818941f16eb4724f204c7338e47b',
     '8de9d1fa3a0254a14f7e28a29d7cd2bc2b08041f344a867985f73248c30c896b'),
)
MASK = (1 << 32) - 1


def digest(blob):
    return sha256(blob).hexdigest()


def _signed(value, width):
    sign = 1 << (width - 1)
    return (value ^ sign) - sign


@dataclass(frozen=True)
class Jump:
    target: int
    link: int                 # destination register; zero on a non-linking jump
    base: int | None = None   # source register on an indirect jump


@dataclass(frozen=True)
class Insn:
    pc: int
    size: int
    bits: int

    def jump(self, reg):
        """Read reg in the *pre-instruction* state, including for jalr ra,...(ra)."""
        w = self.bits
        if self.size == 4:
            if w & 0x7f == 0x6f:  # JAL
                imm = ((w >> 31) << 20 | (w & 0xff000) | ((w >> 20) & 1) << 11
                       | ((w >> 21) & 0x3ff) << 1)
                return Jump((self.pc + _signed(imm, 21)) & MASK, (w >> 7) & 31)
            if w & 0x707f == 0x67:  # JALR
                base = (w >> 15) & 31
                return Jump((reg(base) + _signed(w >> 20, 12)) & (MASK - 1), (w >> 7) & 31, base)
        else:
            op = w & 0xe003
            if op in (0x2001, 0xa001):  # C.JAL (RV32), C.J
                imm = (((w >> 12) & 1) << 11 | ((w >> 11) & 1) << 4 | ((w >> 9) & 3) << 8
                       | ((w >> 8) & 1) << 10 | ((w >> 7) & 1) << 6 | ((w >> 6) & 1) << 7
                       | ((w >> 3) & 7) << 1 | ((w >> 2) & 1) << 5)
                return Jump((self.pc + _signed(imm, 12)) & MASK, int(op == 0x2001))
            base = (w >> 7) & 31
            if base and w & 0xe07f == 0x8002:  # C.JR / C.JALR, not C.EBREAK
                return Jump(reg(base) & (MASK - 1), (w >> 12) & 1, base)
        return None

    def access(self):
        """(mnemonic, bytes) for ordinary scalar accesses; normalize C.LW/C.SW."""
        w = self.bits
        if self.size == 2:
            return {0x4000: ('lw', 4), 0x4002: ('lw', 4), 0xc000: ('sw', 4),
                    0xc002: ('sw', 4)}.get(w & 0xe003)
        f = (w >> 12) & 7
        if w & 0x7f == 0x03:
            return {0: ('lb', 1), 1: ('lh', 2), 2: ('lw', 4), 4: ('lbu', 1), 5: ('lhu', 2)}.get(f)
        if w & 0x7f == 0x23:
            return {0: ('sb', 1), 1: ('sh', 2), 2: ('sw', 4)}.get(f)
        return None


def span(blob, base, pc, size):
    off = pc - base
    need(0 <= off <= len(blob) - size, f'Truncated CODE span at {pc:#x}')
    return blob[off:off+size]


def decode(blob, base, pc):
    need(not pc & 1, f'Unaligned RV32 PC {pc:#x}')
    w = int.from_bytes(span(blob, base, pc, 2), 'little')
    need(w & 31 != 31, f'Unsupported long instruction at {pc:#x}')
    if w & 3 != 3:
        return Insn(pc, 2, w)
    return Insn(pc, 4, int.from_bytes(span(blob, base, pc, 4), 'little'))


def instructions(blob, entry):
    pc, end = entry, entry + len(blob)
    ops = []
    while pc < end:
        op = decode(blob, entry, pc)
        ops.append(op)
        pc += op.size
    return tuple(ops)


def check_call(op, jump, target, ra, worker):
    need(op is not None and worker.get(op.pc) == op and jump is not None
         and jump.link == 1 and jump.target == target and ra == op.pc + op.size and ra in worker,
         f'No decoded worker call edge to {target:#x} with continuation {ra:#x}')


def check_return(jump, continuation, observed_pc):
    need(jump is not None and jump.link == 0 and jump.base is not None
         and jump.target == continuation == observed_pc,
         f'No executed indirect return to {continuation:#x}')


def check_pairs(views, pins):
    need(len(views) == len(pins) and all(
        len(pair) == 2 and all(type(b) is bytes for b in pair) and tuple(map(digest, pair)) == pin
        for pair, pin in zip(views, pins, strict=True)), 'Unidentified ordered loader CODE/live DATA tuple')


@dataclass(frozen=True)
class View:
    name: str
    code: bytes
    data: bytes
    body: tuple[Insn, ...]
    body_sha256: str
    detour: Insn | None

    @property
    def entry(self):
        return self.body[0].pc


def bind(views, proof):
    """Check both complete loader views before any fixture constructor runs."""
    b, loader = proof['build'], proof['loader']
    rows = tuple(loader['rows'][n] for n in ('parent', 'candidate'))
    pins = tuple((row['copied'], row['runtime_data']) for row in rows)
    need(pins == PINS and all(row['checked_pair'] and row['published'] and row['exposed']
                             and row['result'] == 0 and row['requests'] == row['copies'] == 2
                             and row['code'] == row['copied'] and row['data'] != row['runtime_data']
                             for row in rows)
         and (b['code'], b['data']) == (rows[1]['copied'], rows[1]['data'])
         and not any((proof['hardware'], proof['installable'], b['production_selected'],
                      loader['production_selected'])), 'Not the catalogued checked-loader primary receipt')
    check_pairs(views, pins)
    old, new = (p[0] for p in views)
    entry, length = b['entry'], b['body_bytes']
    need(b['site'] == PUBLIC and b['original_bytes'] == PUBLIC_END - PUBLIC and b['helpers'] == dict(HELPERS, rxp_defer_site=0x8400a5b6)
         and entry == 0x84055200 and length == 460 and entry + length <= 0x84056000,
         'Wrong public entry, body bounds or helper bindings in receipt')
    native = span(old, CODE, PUBLIC, PUBLIC_END - PUBLIC)
    body = span(new, CODE, entry, length)
    need(digest(native) == b['original_sha256'] and digest(body) == b['body_sha256']
         and span(new, CODE, PUBLIC + 4, len(native) - 4) == native[4:]
         and span(new, CODE, PUBLIC, 4).hex() == b['hook'], 'Wrong loaded primary body or detour bytes')
    detour = decode(new, CODE, PUBLIC)
    need(detour.size == 4 and detour.bits & 0xfff == 0x6f
         and detour.jump(lambda _i: 0) == Jump(entry, 0), 'Public entry is not a non-linking JAL to rxp_consume')
    return (View(NAMES[0], *views[0], instructions(native, PUBLIC), digest(native), None),
            View(NAMES[1], *views[1], instructions(body, entry), digest(body), detour))

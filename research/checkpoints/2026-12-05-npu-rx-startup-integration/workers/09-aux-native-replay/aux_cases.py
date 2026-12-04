"""Fixed synthetic samples and independent transaction/final-state expectations."""
from dataclasses import dataclass

BASE, ALT, ENTRY = 0x84000000, 0x86000000, 0x84008f6e
PUSH, DISPATCH = 0x84004d0e, 0x8400b074
LOCK, UNLOCK, COMMON = 0x840064b4, 0x8400651c, 0x8400ac30
LOCK_ARG, STAT_PTR, META_PTR = 0x3e901ba8, 0x3e901f08, 0x3e90396c
COUNT, STATUS, DATA = 0x1fb50fe4, 0x1fb50fe0, 0x1fb50fdc
ACK = 0x40000000

# These are fixture coordinates, not claims about production gp or allocations.
GP, STATS, RING = 0x3e904000, 0x3e905100, 0x46000000
INDEX, RING_PTR, TOTAL = GP + 0x7d8, GP + 0x7e0, GP + 0x7e4
META_RAW = 0xc5002000
DESC_NEG, DESC_POS = 0x45001000, 0x45003800
NEG_WORD, POS_WORD = 0xa5ff1a2d, 0xc2a468f5
ENTRY_A0 = 0x5a6b7c8d

# (base, length, guest writable). Descriptor words flank the synthetic alias
# 0x45002000 at signed slot offsets -2*0x800 and +3*0x800.
REGIONS = (
    (0x3e901000, 0x1000, False), (0x3e903000, 0x1000, False),
    (0x3e904000, 0x1000, True), (0x3e905000, 0x1000, True),
    (RING, 0x8000, True),
    (0x45001000, 0x1000, False), (0x45003000, 0x1000, False),
)
SEED = (
    (STAT_PTR, 4, STATS), (META_PTR, 4, META_RAW),
    (INDEX, 2, 7), (RING_PTR, 4, RING), (TOTAL, 4, 0x10203040),
    (STATS+4, 4, 0xffffffff), (STATS+8, 4, 0x41),
    (STATS+12, 4, 0x101), (STATS+24, 4, 0xfffffffe),
    (DESC_NEG, 4, NEG_WORD), (DESC_POS, 4, POS_WORD),
)


def r(a, v, n=4):
    return ('r', a, n, v)


def w(a, v, n=4):
    return ('w', a, n, v)


def call(a, *args):
    return ('call', a, args)


def ret(a, value):
    return ('ret', a, value)


def leaf(a, value, *args):
    return ('leaf', a, args, value)


@dataclass(frozen=True)
class Case:
    name: str
    reads: tuple    # (address, word) in the prescribed order; no backing device
    returns: tuple  # (lower ordinary boundary PC, prescribed a0)
    trace: tuple    # exact observations, including the two executed helpers
    a0: int         # expected a0 at service return sentinel
    seed: tuple = ()   # overrides to SEED: (address, bytes, value)
    final: tuple = ()  # expected changes to seeded SRAM/queue, not to MMIO


CASES = (
    Case('zero-count', ((COUNT, 0xa5010000),), (),
         (r(COUNT, 0xa5010000),), ENTRY_A0),
    Case('initial-busy', ((COUNT, 0x01050003), (STATUS, 0x8001aa55)), (),
         (r(COUNT, 0x01050003), r(STATUS, 0x8001aa55)), ENTRY_A0),
    Case('direct-budget', ((COUNT, 0xef010001), (STATUS, 0x20418021)),
         ((LOCK, 0xabcd0001), (UNLOCK, 0x92bc0019)), (
             r(COUNT, 0xef010001), r(STATUS, 0x20418021), call(PUSH, 0x8021),
             leaf(LOCK, 0xabcd0001, LOCK_ARG),
             r(RING_PTR, RING), r(INDEX, 7, 2), r(TOTAL, 0xffffffff), r(STAT_PTR, STATS),
             w(RING+14, 0x8021, 2), w(TOTAL, 0),
             r(STATS+24, 0xfffffffe), w(STATS+24, 0xffffffff), w(INDEX, 8, 2),
             leaf(UNLOCK, 0x92bc0019, LOCK_ARG), ret(PUSH, 0x92bc0019),
             r(STAT_PTR, STATS), r(STATS+4, 0xffffffff), w(STATS+4, 0), w(STATUS, ACK),
         ), 0x92bc0019, seed=((TOTAL, 4, 0xffffffff),), final=(
             (RING+14, 2, 0x8021), (TOTAL, 4, 0), (STATS+24, 4, 0xffffffff),
             (INDEX, 2, 8), (STATS+4, 4, 0),
         )),
    Case('dispatch-zero-budget', ((COUNT, 0x77010001), (STATUS, 0x2200fffe), (DATA, 0x6e17cafe)),
         ((COMMON, 0),), (
             r(COUNT, 0x77010001), r(STATUS, 0x2200fffe), r(DATA, 0x6e17cafe),
             call(DISPATCH, 0xfffffffe, 0xcafe, 0x17), r(META_PTR, META_RAW), r(DESC_NEG, NEG_WORD),
             leaf(COMMON, 0, 0xfffffffe, 0x2345, 0xcafe, 0x17, 1, 2), ret(DISPATCH, 0),
             r(STAT_PTR, STATS), r(STATS+8, 0x41), w(STATS+8, 0x42), w(STATUS, ACK),
         ), 0, final=((STATS+8, 4, 0x42),)),
    Case('dispatch-fallback-then-busy', (
         (COUNT, 0x72220004), (STATUS, 0x2200fffe), (DATA, 0x6e17cafe),
         (STATUS, 0x05400003), (DATA, 0xad0bf00d), (STATUS, 0x80010077)),
         ((COMMON, 0), (COMMON, 0x80000011), (LOCK, 0xabcd0002), (UNLOCK, 0x6fc05431)), (
             r(COUNT, 0x72220004), r(STATUS, 0x2200fffe), r(DATA, 0x6e17cafe),
             call(DISPATCH, 0xfffffffe, 0xcafe, 0x17), r(META_PTR, META_RAW), r(DESC_NEG, NEG_WORD),
             leaf(COMMON, 0, 0xfffffffe, 0x2345, 0xcafe, 0x17, 1, 2), ret(DISPATCH, 0),
             r(STAT_PTR, STATS), r(STATS+8, 0x41), w(STATS+8, 0x42), w(STATUS, ACK),
             r(STATUS, 0x05400003), r(DATA, 0xad0bf00d),
             call(DISPATCH, 3, 0xf00d, 0x0b), r(META_PTR, META_RAW), r(DESC_POS, POS_WORD),
             leaf(COMMON, 0x80000011, 3, 0x0d1e, 0xf00d, 0x0b, 1, 2), ret(DISPATCH, 0x80000011),
             r(STAT_PTR, STATS), r(STATS+8, 0x42), w(STATS+8, 0x43),
             call(PUSH, 3), leaf(LOCK, 0xabcd0002, LOCK_ARG),
             r(RING_PTR, RING), r(INDEX, 0x3fff, 2), r(TOTAL, 0x10203040), r(STAT_PTR, STATS),
             w(RING+0x7ffe, 3, 2), w(TOTAL, 0x10203041),
             r(STATS+24, 0xfffffffe), w(STATS+24, 0xffffffff), w(INDEX, 0, 2),
             leaf(UNLOCK, 0x6fc05431, LOCK_ARG), ret(PUSH, 0x6fc05431),
             r(STAT_PTR, STATS), r(STATS+12, 0x101), w(STATS+12, 0x102),
             w(STATUS, ACK), r(STATUS, 0x80010077),
         ), 0x6fc05431, seed=((INDEX, 2, 0x3fff),), final=(
             (STATS+8, 4, 0x43), (RING+0x7ffe, 2, 3), (TOTAL, 4, 0x10203041),
             (STATS+24, 4, 0xffffffff), (INDEX, 2, 0), (STATS+12, 4, 0x102),
         )),
    Case('fallback-null-stats', ((COUNT, 0xd3120001), (STATUS, 0x04200003), (DATA, 0xb21df08a)),
         ((COMMON, 1), (LOCK, 0xabcd0003), (UNLOCK, 0)), (
             r(COUNT, 0xd3120001), r(STATUS, 0x04200003), r(DATA, 0xb21df08a),
             call(DISPATCH, 3, 0xf08a, 0x1d), r(META_PTR, META_RAW), r(DESC_POS, POS_WORD),
             leaf(COMMON, 1, 3, 0x0d1e, 0xf08a, 0x1d, 1, 2), ret(DISPATCH, 1), r(STAT_PTR, 0),
             call(PUSH, 3), leaf(LOCK, 0xabcd0003, LOCK_ARG),
             r(RING_PTR, RING), r(INDEX, 7, 2), r(TOTAL, 0x10203040), r(STAT_PTR, 0),
             w(RING+14, 3, 2), w(TOTAL, 0x10203041), w(INDEX, 8, 2),
             leaf(UNLOCK, 0, LOCK_ARG), ret(PUSH, 0), r(STAT_PTR, 0), w(STATUS, ACK),
         ), 0, seed=((STAT_PTR, 4, 0),), final=(
             (RING+14, 2, 3), (TOTAL, 4, 0x10203041), (INDEX, 2, 8),
         )),
)

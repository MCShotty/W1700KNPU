"""Synthetic primary RX inputs and expected ownership, separate from the guest.

The model is for selected TX7 (including the unchanged primary entry in the
reader/secondary controls) and the proposed replacement. It uses no loader or
emulator modules. A scheduler attempt, a returned status and a retired FIFO
record are different things.
"""
from dataclasses import dataclass
from functools import cached_property
import struct

SLOTS = 512
RECORD_BYTES = 12
HOST_BYTES = 24
BUFFER_BYTES = 2048
PAYLOAD_OFFSET = 128
FIRST_ID = 7
TOTAL = 96
FLOW = 17
REASON = 1
FRAGMENT = 8
FLAGS = (FRAGMENT << 2) | 3  # last + owned
EMPTY = struct.pack('<I8x', 0xffffffff)
NORMAL_CASES = ('ok', 'busy', 'empty', 'retry', 'held')
CASES = NORMAL_CASES + ('budget',)
STAT_OFFSETS = (0x14, 0x18, 0x24, 0x28, 0x2c, 0x30, 0x34, 0x38, 0x6c, 0x8c, 0xec)


def payload(ordinal):
    """A normal one-fragment RX header + private test Ethernet frame."""
    rxd = struct.pack('<8I', (2 << 27) | TOTAL, 0, 1 << 7, 0, 0, 0, 0, 0)
    eth = bytes.fromhex('02000000000202000000000188b5')
    return rxd + eth + bytes(i ^ (ordinal & 255) for i in range(TOTAL - len(rxd) - len(eth)))


def metadata(ordinal):
    return 0x12340542 ^ ((ordinal & 255) << 24)


def record(ordinal):
    return struct.pack('<IHHHBB', FIRST_ID + ordinal, FLOW, TOTAL, TOTAL, FLAGS, REASON)


def dma_alias(address):
    return (address & 0x3fffffff) | 0x80000000


def scheduler_args(pool, lane, ordinal):
    source = dma_alias(pool + BUFFER_BYTES * (FIRST_ID + ordinal)) + PAYLOAD_OFFSET
    return [source, TOTAL, lane, FLOW, REASON, FRAGMENT, TOTAL, 1, metadata(ordinal)]


def cleanup_stores(base):
    return [(base, 4, 0xffffffff), (base + 4, 4, 0), (base + 8, 2, 0),
            (base + 11, 1, 0), (base + 10, 1, 0)]  # ownership byte last


@dataclass(frozen=True)
class Attempt:
    ordinal: int
    host: int
    result: str  # ok, busy (returned), or held (cut inside the real writer)
    retire: bool

    @property
    def look(self):
        return (self.host + 2) % SLOTS

    @property
    def word(self):
        return {'ok': 0, 'busy': 0xffffffff, 'held': None}[self.result]

    @property
    def producer_writes(self):
        if self.result == 'busy':
            return ((self.host - 1) % SLOTS, self.host)
        return ((self.host + 1) % SLOTS,) if self.result == 'ok' else ()

    def events(self, held34=False):
        pre = ('stats+24', 'scheduler', 'stats+8c', 'lookahead')
        if self.result == 'held':
            # Whether the writer's first counter precedes this device cut is
            # measured with a *direct* native scheduler call on selected CODE.
            return pre + ('writer',) + (('stats+34',) if held34 else ()) + ('gdma-held',)
        if self.result == 'busy':
            path = ('stats+ec', 'producer', 'producer', 'scheduler-return')
            if not self.retire:
                return pre + path + ('defer-site', 'defer-tail', 'native-epilogue')
            path += ('stats+6c',)
        else:
            path = ('writer', 'stats+34', 'extra', 'info', 'fence', 'owner', 'fence',
                    'stats+38', 'producer', 'scheduler-return', 'stats+30')
        return pre + path + ('free', 'source-id', 'stats+18', 'free-return') + ('clear',) * 5 + ('cursor', 'stats+14')


@dataclass(frozen=True)
class Turn:
    attempts: tuple
    empty_probe: int | None
    drained: int                  # cumulative FIFO retirement at this boundary
    host: int                     # expected producer on return/cut


@dataclass(frozen=True)
class Plan:
    lane: int
    case: str

    def __post_init__(self):
        if self.lane not in (0, 1) or self.case not in CASES:
            raise ValueError(f'Unqualified primary lane/case: {self.lane}/{self.case}')

    @property
    def offered(self):
        return 0 if self.case == 'empty' else 257 if self.case == 'budget' else 2

    @property
    def host_head(self):
        return 0 if self.case == 'busy' or (self.lane == 1 and self.case == 'retry') else SLOTS - 1

    @staticmethod
    def fifo_at(ordinal):
        return (SLOTS - 1 + ordinal) % SLOTS

    @cached_property
    def turns(self):
        ordinal, host = 0, self.host_head
        turns = []
        for turn in range(2 if self.case == 'retry' else 1):
            attempts, empty = [], None
            for _ in range(1 if self.lane else 256):
                if ordinal == self.offered:
                    empty = ordinal
                    break
                busy = self.case == 'busy' or (self.case == 'retry' and turn == 0 and ordinal == 1 - self.lane)
                result = 'held' if self.case == 'held' else 'busy' if busy else 'ok'
                retire = result == 'ok' or (result == 'busy' and self.lane == 1)
                attempts.append(Attempt(ordinal, host, result, retire))
                if not retire:
                    break
                ordinal += 1
                if result == 'ok':
                    host = (host + 1) % SLOTS
            turns.append(Turn(tuple(attempts), empty, ordinal, host))
        return tuple(turns)

    @cached_property
    def attempts(self):
        return tuple(a for t in self.turns for a in t.attempts)

    @cached_property
    def busy_look(self):
        return next((a.look for a in self.attempts if a.result == 'busy'), None)

    @property
    def drained(self):
        return self.turns[-1].drained

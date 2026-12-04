"""Byte/ownership oracles for the singleton handoff. No guest or build imports."""
from dataclasses import dataclass, replace
from struct import pack, unpack, unpack_from

N, SLOT, ITEM, ENTRY = 512, 24, 12, 40
PAGE, POST_LEN, ALLOC, PULL = 4096, 1800, 2120, 32
WIRE_LEN = 96
DMA_ADDR, COPY_OUT = 0x87200000, 0x41c00000
ID, FLOW, REASON, META = 7, 17, 1, 0x12340542
FLAGS = 2 | (8 << 2)                              # terminal, singleton; owner separate
EMPTY_ITEM = b'\xff' * 4 + bytes(8)
GUARD = b'\xa5'
REFILL = 'mt76_npu_fill_rx_queue'
DELIVERY = 'ieee80211_rx_list'
POLL_SERVICES = ('__dma_sync_single_for_cpu', 'napi_build_skb', 'skb_pull',
                 'regmap_write', DELIVERY)


class HandoffError(AssertionError):
    pass


def need(condition, reason):
    if not condition:
        raise HandoffError(reason)


def wire(marker):
    """Normal 32-byte RXD followed by 64 Ethernet bytes (without FCS); cf. s9:17-22."""
    need(marker in (0, 1), 'Unqualified payload marker')
    eth = bytes.fromhex('02000000000202000000000188b5')
    return (pack('<8I', (2 << 27) | WIRE_LEN, 0, 0x80, 0, 0, 0, 0, 0)
            + eth + bytes(i ^ (0x5a * marker) for i in range(50)))


def item(owned):
    return pack('<IHHHBB', ID, FLOW, WIRE_LEN, WIRE_LEN, FLAGS | int(owned), REASON)


def next_index(i):
    need(0 <= i < N, 'Invalid ring index')
    return (i + 1) % N


@dataclass(frozen=True)
class Cut:
    ring: bytes
    page: bytes
    producer: int

    def slot(self, head):
        need(0 <= head < N and len(self.ring) == SLOT*N, 'Invalid host ring capture')
        return self.ring[head*SLOT:(head+1)*SLOT]


def check_publication(head, marker, empty, active, pre_owner, published):
    """Check raw snapshots from different RV32 execution cuts, not composed descriptors."""
    old, pending, done = (c.slot(head) for c in (empty, pre_owner, published))
    off = SLOT*head
    need(old == bytes(12) + pack('<I', DMA_ADDR) + bytes(8)
         and empty.ring == bytes(off) + old + bytes((N-1-head)*SLOT)
         and empty.page == GUARD*PAGE and empty.producer == head, 'Bad unowned host baseline')
    need(active == empty, 'Early ACTIVE/DONE exposed host bytes, ownership or index')
    ctrl, info, meta, dma, _, _ = unpack('<6I', done)
    need(ctrl & 0x3fffffff == 1 | (WIRE_LEN << 1) | (WIRE_LEN << 15) | (1 << 29),
         'Host ctrl is not an owned last singleton of the right lengths')
    need(info & 0xfc1fffff == FLOW | (REASON << 16) | (8 << 26)
         and meta == META and dma == DMA_ADDR and done[12:] == old[12:],
         'Host info/extra/destination changed or do not describe this singleton')
    need(pending == old[:4] + done[4:] and pre_owner.producer == head,
         'Pre-owner cut is not metadata-ready and still unowned')
    for cut in (pre_owner, published):
        need(cut.ring[:off] == empty.ring[:off] and cut.ring[off+SLOT:] == empty.ring[off+SLOT:]
             and cut.page == wire(marker) + GUARD*(PAGE-WIRE_LEN), 'Wrong copied bytes, guard or slot')
    need(published.producer == next_index(head), 'Wrong firmware producer credit')


@dataclass(frozen=True)
class Source:
    fifo: bytes
    cursor: int
    free_cursor: int
    free_count: int
    free_id: int
    counters: tuple   # +0x14, +0x24, +0x28, +0x2c, +0x30, +0x6c, in this order


def check_source(index, unowned, owned, active, scheduler_return, retired):
    off = index*ITEM
    before = EMPTY_ITEM*index + item(False) + EMPTY_ITEM*(N-1-index)
    need(0 <= index < N and unowned.fifo == before and unowned.cursor == index
         and (unowned.free_cursor, unowned.free_count, unowned.free_id) == (0x3fff, 7, 0xffff)
         and len(unowned.counters) == 6, 'Bad primary (not staging) FIFO baseline')
    need(owned == replace(unowned, fifo=before[:off] + item(True) + before[off+ITEM:]),
         'Giving primary ownership changed more than its owner bit')
    def counters(*delta):
        return tuple((a+b) & 0xffffffff for a, b in zip(unowned.counters, delta, strict=True))
    need(active == scheduler_return == replace(owned, counters=counters(0, 1, 0, 0, 0, 0)),
         'The source did not stay owned until the real scheduler return')
    need(retired == replace(owned, fifo=EMPTY_ITEM*N, cursor=next_index(index), free_cursor=0,
                            free_count=8, free_id=ID, counters=counters(1, 1, 0, 0, 1, 0)),
         'Wrong primary clear/counter/cursor or source-ID retirement')


@dataclass(frozen=True)
class HostMemory:
    queue: bytes
    entries: bytes
    ring: bytes
    skb: bytes
    page: bytes
    other_pages: tuple

    @property
    def tail_count(self):
        return unpack_from('<H', self.queue, 44)[0], unpack_from('<I', self.queue, 52)[0]

    def entry(self, head):
        return self.entries[head*ENTRY:(head+1)*ENTRY]


@dataclass(frozen=True)
class Linear:
    typed: tuple
    head_pointer: int
    copies: tuple
    output: bytes


@dataclass(frozen=True)
class Poll:
    frontier: str
    trace: tuple           # descriptor loads and the intervening DMB, in execution order
    services: tuple
    credit: tuple
    linear: Linear | None


def admission(owned, queued, has_buffer):
    """Singleton admission oracle, including the ctrl-only and no-read paths (s7:306-320)."""
    need(queued in (0, 1), 'Expected at most one posted buffer')
    if not queued:
        return (), False
    if not owned:
        return ('ctrl',), False
    return ('ctrl', 'dmb', 'info'), bool(has_buffer)


def check_poll(head, marker, cut, va, mode, before, after, poll):
    """Validate raw memory plus observations; this does not run a driver.

    mode 'posted' leaves Linux bookkeeping alone. 'no-credit' sets queued=0;
    'no-buffer' clears only entry.buf, without changing the RV32 descriptor/page.
    """
    need(mode in ('posted', 'no-credit', 'no-buffer'), 'Unknown host seed mode')
    for image in (before, after):
        need((len(image.queue), len(image.entries), len(image.ring), len(image.skb), len(image.page))
             == (128, ENTRY*N, SLOT*N, PAGE, PAGE), 'Incomplete Linux state capture')
    count, ptr = int(mode != 'no-credit'), va if mode != 'no-buffer' else 0
    entry = before.entry(head)
    need(before.ring == cut.ring and before.page == cut.page and before.tail_count == (head, count)
         and unpack_from('<Q', entry, 0)[0] == ptr and unpack_from('<Q', entry, 16)[0] == DMA_ADDR
         and unpack_from('<H', entry, 32)[0] == POST_LEN, 'Poll seed is not bound to the cut/posted buffer')
    trace, admit = admission(cut.slot(head)[0] & 1, count, ptr != 0)
    need(poll.trace == trace, 'Wrong descriptor-read/barrier sequence')
    if not admit:
        need(poll.frontier == REFILL and before == after and not poll.services and not poll.credit
             and poll.linear is None, 'Rejected poll did not retain queue, ring and backing without service calls')
        return
    off = head*ENTRY
    need(poll.frontier == DELIVERY and poll.credit == (next_index(head),)
         and after.tail_count == (next_index(head), 0) and after.entry(head)[:8] == bytes(8)
         and after.ring == before.ring and after.entries[:off] == before.entries[:off]
         and after.entries[off+ENTRY:] == before.entries[off+ENTRY:]
         and after.page[:WIRE_LEN] == before.page[:WIRE_LEN], 'Wrong Linux ownership transfer or delivery frontier')
    need(len(poll.services) == len(POLL_SERVICES) and set(poll.services) == set(POLL_SERVICES)
         and poll.services[:2] == POLL_SERVICES[:2] and poll.services[-1] == DELIVERY,
         'Wrong Linux services for the admitted linear packet')
    skb = poll.linear
    eth = wire(marker)[PULL:]
    length = len(eth)
    need(skb is not None and skb.typed == (length, length, 0, va+PULL, 0, 2696, 1, 2412, 0)
         and skb.head_pointer == va and skb.copies == ((COPY_OUT, va+PULL, length),)
         and skb.output == eth + GUARD*(PAGE-length), 'Wrong linear skb geometry, Ethernet readback or guard')

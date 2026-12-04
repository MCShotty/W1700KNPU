"""Hand-specified synthetic observations; no dependency on the checker.

The tables give literal results (IDs, pointers, headers and indices). The
builders arrange those observations and assign capture sequence numbers; they
do not run firmware, generate device state, or calculate expected results.
"""
from __future__ import annotations

import argparse
import json
from typing import Any, Callable, NamedTuple

JSONObject = dict[str, Any]

# Stand-in guest addresses, not a real board configuration.
RING = (
    (0x3e9093d4, 0x3e901f28, 0x31000000, 0x1fb50908),
    (0x3e9093d8, 0x3e901f2c, 0x31010000, 0x1fb50918),
)
RESULT_BYTE = 0x3e93ffbb


class Capture:
    def __init__(self) -> None:
        self.rows: list[JSONObject] = []

    def cpu(self, kind: str, pc: int, **fields: Any) -> None:
        self.rows.append(dict(kind=kind, cpu=2, pc=0x84000000 + pc, **fields))

    def r(self, pc: int, address: int, value: int, width: int = 4) -> None:
        self.cpu('load', pc, address=address, width=width, value=value)

    def w(self, pc: int, address: int, value: int, width: int = 4) -> None:
        self.cpu('store', pc, address=address, width=width, value=value)

    def call(self, pc: int, target: int, *args: int) -> None:
        self.cpu('call', pc, target=0x84000000 + target, args=list(args))

    def ret(self, pc: int, target: int, a0: int | None) -> None:
        self.cpu('return', pc, target=0x84000000 + target, a0=a0)

    def ack(self) -> None:
        # Hypothetical observer annotation, not an IRQ injected into anything.
        self.rows.append(dict(kind='message_irq_ack', cpu=0, irq=9))

    def doc(self, kind: str = 'returned', reason: str | None = None) -> JSONObject:
        end = dict(kind=kind) if reason is None else dict(kind=kind, reason=reason)
        return dict(format='band-chronology/1',
                    context=dict(cpu=2, gp=0x3e909000, sp=0x3e940000, link=0x84001000),
                    end=end, events=[dict(row, seq=100 + 3*i) for i, row in enumerate(self.rows)])


def _begin(ring: int, budget: int, index: int) -> Capture:
    c = Capture()
    sw, slot, base, _ = RING[ring]
    c.cpu('entry', 0x9da4, args=[ring, budget])
    c.r(0x9db2, sw, index)
    c.w(0x9de0, RESULT_BYTE, 0, 1)
    c.r(0x9de8, slot, base)
    return c


def _inspect_rx(c: Capture, rx: int, status: int, ptr: int) -> None:
    c.r(0x9e2e, rx + 4, status)
    c.r(0x9e6a, 0x3e902ab8, 0x14000000)
    c.r(0x9e6e, rx + 8, ptr)


def _pop(c: Capture, head: int, next_head: int, ident: int | None, tail: int = 13,
         result: int | None = None) -> None:
    c.call(0x9e74, 0x4c16)
    c.r(0x4c22, 0x3e901bb8, 0x35)
    c.w(0x4c40, 0x1ec031d4, 0x240)
    c.r(0x4c44, 0x1ec03054, 0x200)
    c.r(0x4c4a, 0x3e901bb4, head, 2)
    c.r(0x4c52, 0x3e908818, 16)
    c.r(0x4c72, 0x3e9097ec, tail, 2)
    if ident is None:
        c.w(0x4cc6, 0x1ec03254, 0x200)
        c.ret(0x4cca, 0x9e78, 0xffffffff)
    else:
        c.r(0x4c94, 0x3e9097dc, 0x3e960000)
        c.r(0x4c9a, 0x3e960000 + 2*head, ident, 2)
        c.w(0x4ca2, 0x3e901bb4, next_head, 2)
        c.w(0x4cb0, 0x1ec03254, 0x200)
        c.ret(0x4cb2, 0x9e78, ident if result is None else result)


def _replace(c: Capture, rx: int, new: int) -> None:
    c.r(0x9e80, 0x3e902ab8, 0x14000000)
    c.w(0x9e9e, rx + 8, new)
    c.w(0x9eaa, rx + 4, 0x800)


class Slot(NamedTuple):
    band: int
    start: int
    advance: int
    desc: int
    lookahead: int
    header: int
    masked_header: int


def _out(c: Capture, rx: int, slot: Slot, old: int, old_id_arg: int, len16: int,
         tags: tuple[int, int], words: tuple[int, int, int, int], stop: str = '') -> None:
    # words are literal +24,+20,+28,+34 values, in that order.
    c.call(0x9eb6, 0xf1ea, old, len16, old_id_arg, rx + 0x10, RESULT_BYTE)
    c.r(0xf1f0, rx + 0x10, tags[0])
    c.r(0xf266, rx + 0x18, tags[1])
    if slot.band == 0:
        cursor = 0x3e903978
        c.r(0xf26c, 0x3e9021ec, 0x32000000)
        c.r(0xf270, 0x3e901f38, 0x33000000)
        c.r(0xf278, cursor, slot.start, 2)
        c.w(0xf286, RESULT_BYTE, 0, 1)
        c.r(0xf28c, slot.desc + 4, 0x40800000 if stop == 'tx-current' else 0x80000000)
        if stop == 'tx-current':
            return
        c.r(0xf348, 0x3e9021ec, 0x32000000)
        c.r(0xf34e, slot.lookahead + 4, 0 if stop == 'tx-next' else 0x80000000)
        reload_pc, next_pc = 0xf4c8, (0xf4de if slot.advance else 0xf520)
    else:
        cursor = 0x3e9021f4
        c.r(0xf2e6, 0x3e90459c, 0x32010000)
        c.r(0xf2e8, 0x3e902abc, 0x33010000)
        c.r(0xf2f0, cursor, slot.start, 2)
        c.w(0xf2fe, RESULT_BYTE, 1, 1)
        c.r(0xf304, slot.desc + 4, 0x40800000 if stop == 'tx-current' else 0x80000000)
        if stop == 'tx-current':
            return
        c.r(0xf37c, 0x3e90459c, 0x32010000)
        c.r(0xf380, slot.lookahead + 4, 0 if stop == 'tx-next' else 0x80000000)
        reload_pc, next_pc = 0xf4ea, (0xf500 if slot.advance else 0xf514)
    if stop == 'tx-next':
        return

    c.w(0xf3ae, slot.header + 0x24, words[0])
    c.w(0xf3b6, slot.header + 0x20, words[1])
    c.w(0xf3ca, slot.header + 0x28, words[2])
    c.w(0xf3da, slot.header + 0x30, old)
    c.w(0xf3de, slot.header + 0x34, words[3])
    c.w(0xf3e8, slot.desc, slot.masked_header)
    c.w(0xf3ea, slot.desc + 8, 0)
    c.w(0xf3ee, slot.desc + 4, 0x40800000)
    if stop == 'before-readback':
        return
    c.r(0xf3f0, slot.desc + 4, 0x40800000)
    c.r(reload_pc, cursor, slot.start, 2)
    c.w(next_pc, cursor, slot.advance, 2)
    c.ret(0xf45e, 0x9eba, 0)


def _band_pub(c: Capture, site: int, link: int, band: int, count: int, index: int) -> None:
    c.call(site, 0xf1b4, band, count)
    if band == 0:
        c.r(0xf1be, 0x3e904700, 0x1d001000)
        c.r(0xf1c4, 0x3e903978, index, 2)
        c.w(0xf1c8, 0x1d001008, index)
        c.ret(0xf1ca, link, None)
    else:
        c.r(0xf1dc, 0x3e9046fc, 0x1d002000)
        c.r(0xf1e2, 0x3e9021f4, index, 2)
        c.w(0xf1e6, 0x1d002008, index)
        c.ret(0xf1e8, link, None)


def _finish(c: Capture, ring: int, cursor: int, answer: int = 1) -> JSONObject:
    c.w(0x9ef4, RING[ring][0], cursor)
    c.ret(0x9f12, 0x1000, answer)
    return c.doc()


def wrap0(stop: str = '') -> JSONObject:
    # Origin 2, served ring 1, outgoing band 0. RX and band 0 both wrap.
    c = _begin(1, 1, 1023)
    rx = 0x31017fe0
    _inspect_rx(c, rx, 0x8000a5c7, 0x94001800)
    _pop(c, 15, 0, 0x000b)
    _replace(c, rx, 0x94005800)
    _out(c, rx, Slot(0, 511, 0, 0x32001ff0, 0x32000000, 0x3300ff80, 0x1300ff80),
         0x94001800, 3, 0xa5c7, (0xa9ffc051, 0xd9001234),
         (0x00210a59, 0x00030184, 0x0fff0008, 0x5c7), stop)
    if stop == 'before-readback':
        c.ack()
        return c.doc('prefix')
    if stop == 'tx-current':
        c.ack()
        return c.doc('blocked', 'tx-current')
    c.w(0x9f8c, 0x1fb50918, 1023)
    c.r(0x9f96, RESULT_BYTE, 0, 1)
    _band_pub(c, 0x9f9e, 0x9fa2, 0, 1, 0)
    return _finish(c, 1, 0)


def wrap1() -> JSONObject:
    # Non-sentinel +28 branch and sign extension of OLD ID 0xfffe at the call.
    c = _begin(0, 2, 7)
    rx = 0x310000e0
    _inspect_rx(c, rx, 0x80002123, 0x9bfff000)
    _pop(c, 15, 0, 0x0012)
    _replace(c, rx, 0x94009000)
    _out(c, rx, Slot(1, 1023, 0, 0x32013ff0, 0x32010000, 0x3302ff80, 0x1302ff80),
         0x9bfff000, 0xfffffffe, 0x2123, (0x1248c123, 0x27000044),
         (0x00210427, 0xfffe0180, 0x01230008, 0x123))
    c.r(0x9e2e, 0x31000104, 0)
    c.r(0x9fac, 0x3e904640, 0)
    c.w(0x9fc2, 0x1fb50908, 7)
    c.r(0x9f96, RESULT_BYTE, 1, 1)
    _band_pub(c, 0x9f9e, 0x9fa2, 1, 1, 0)
    return _finish(c, 0, 8)


class Packet(NamedTuple):
    rx: int
    head: int
    pop_advance: int
    pop_id: int
    old: int
    new: int
    old_id: int
    word20: int
    slot: Slot


# Last band of the group of eight is 1; the ninth packet goes to band 0.
MIXED = (
    Packet(0x31007f00,15,0,0x30,0x94010000,0x94018000,0x20,0x00200180,
           Slot(0,4,5,0x32000040,0x32000050,0x33000200,0x13000200)),
    Packet(0x31007f20,0,1,0x31,0x94010800,0x94018800,0x21,0x00210180,
           Slot(1,8,9,0x32010080,0x32010090,0x33010400,0x13010400)),
    Packet(0x31007f40,1,2,0x32,0x94011000,0x94019000,0x22,0x00220180,
           Slot(1,9,10,0x32010090,0x320100a0,0x33010480,0x13010480)),
    Packet(0x31007f60,2,3,0x33,0x94011800,0x94019800,0x23,0x00230180,
           Slot(0,5,6,0x32000050,0x32000060,0x33000280,0x13000280)),
    Packet(0x31007f80,3,4,0x34,0x94012000,0x9401a000,0x24,0x00240180,
           Slot(0,6,7,0x32000060,0x32000070,0x33000300,0x13000300)),
    Packet(0x31007fa0,4,5,0x35,0x94012800,0x9401a800,0x25,0x00250180,
           Slot(0,7,8,0x32000070,0x32000080,0x33000380,0x13000380)),
    Packet(0x31007fc0,5,6,0x36,0x94013000,0x9401b000,0x26,0x00260180,
           Slot(1,10,11,0x320100a0,0x320100b0,0x33010500,0x13010500)),
    Packet(0x31007fe0,6,7,0x37,0x94013800,0x9401b800,0x27,0x00270180,
           Slot(1,11,12,0x320100b0,0x320100c0,0x33010580,0x13010580)),
    Packet(0x31000000,7,8,0x38,0x94014000,0x9401c000,0x28,0x00280180,
           Slot(0,8,9,0x32000080,0x32000090,0x33000400,0x13000400)),
)


def batch(*, eighth_empty: bool = False, ninth_busy: bool = False) -> JSONObject:
    c = _begin(0, 9, 1016)
    for i, p in enumerate(MIXED):
        _inspect_rx(c, p.rx, 0x80000fed, p.old)
        if i == 7 and eighth_empty:
            _pop(c, 6, 7, None, tail=7)
            c.w(0x9f3e, 0x31007fe4, 0x800)
            c.r(0x9f4c, RESULT_BYTE, 1, 1)
            c.w(0x9f54, 0x1fb50908, 1023)
            _band_pub(c, 0x9f58, 0x9f5c, 1, 7, 11)
            return _finish(c, 0, 0)
        _pop(c, p.head, p.pop_advance, p.pop_id, tail=7 if eighth_empty else 13)
        _replace(c, p.rx, p.new)
        stop = 'tx-next' if i == 8 and ninth_busy else ''
        _out(c, p.rx, p.slot, p.old, p.old_id, 0xfed,
             (0x02004000 if p.slot.band else 0x00004000, 0x12000000),
             (0x00210012, p.word20, 0x00010008, 0xfed), stop)
        if stop:
            c.ack()
            return c.doc('blocked', 'tx-next')
        if i == 7:
            c.r(0x9f4c, RESULT_BYTE, 1, 1)
            c.w(0x9f54, 0x1fb50908, 1023)
            c.ack()
            _band_pub(c, 0x9f58, 0x9f5c, 1, 8, 12)
    c.w(0x9fc2, 0x1fb50908, 0)
    c.r(0x9f96, RESULT_BYTE, 0, 1)
    _band_pub(c, 0x9f9e, 0x9fa2, 0, 1, 9)
    return _finish(c, 0, 1)


def refused(*, occupied_ffff: bool = False) -> JSONObject:
    c = _begin(1, 3, 2)
    _inspect_rx(c, 0x31010040, 0x80000678, 0x94004000)
    if occupied_ffff:
        _pop(c, 15, 0, 0xffff, result=0xffffffff)
    else:
        _pop(c, 15, 0, None, tail=0)
    c.w(0x9f3e, 0x31010044, 0x800)
    c.w(0x9fc2, 0x1fb50918, 2)
    return _finish(c, 1, 3)


def idle() -> JSONObject:
    c = _begin(0, 128, 8)
    c.r(0x9e2e, 0x31000104, 0x00000800)
    c.r(0x9fac, 0x3e904640, 0)
    return _finish(c, 0, 8, answer=0)


FIXTURES: dict[str, Callable[[], JSONObject]] = {
    'wrap0': wrap0,
    'wrap1': wrap1,
    'batch': batch,
    'eighth-empty': lambda: batch(eighth_empty=True),
    'ninth-busy': lambda: batch(ninth_busy=True),
    'current-busy': lambda: wrap0('tx-current'),
    'before-readback': lambda: wrap0('before-readback'),
    'empty': refused,
    'occupied-ffff': lambda: refused(occupied_ffff=True),
    'idle': idle,
}


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('name', choices=sorted(FIXTURES))
    print(json.dumps(FIXTURES[p.parse_args().name](), indent=2))

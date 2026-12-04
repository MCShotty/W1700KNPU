#!/usr/bin/env python3
"""Offline W1700K register-binding checker (stdlib only).

  python3 register_binding.py wire.json through-314.json layout.json \
      --completion completion.json

OWNER.json from s1 is also accepted. Without --completion the result is
setup-only. The catalogue has neither raw wire rows nor a wire serializer:
layout.json must describe the independently identified common byte layout:
  {"bytes": N, "op": [offset,width], "index": [offset,width],
   "value": [offset,4], "endian": "little", "source": "serializer/export reference"}
Offsets are in the complete request, not the reply. No search for matching
bytes and no default reply flags, payload, or status interpretation.

completion.json is a normalized export of ONE returned native 8400c284 call:
  {"entry": <PC>, "returned": true, "rc": 0, "physical": false,
   "space": "bus" or "fixture", "events": [[kind,PC,address,width,value], ...]}
Use JSON integers (including for addresses). Export the *complete ordered
projection* onto R/S below, with absolute addresses, widths in bytes, actual
load values ('r'), and witnessed retired stores ('s'), not expected rows.
A pre-store hook alone is not retirement. s2's chip log is relative and does
not record this whole projection; it is not a substitute for this export.
'bus' requires numeric equality with the selected wire pointers; it doesn't
establish a common execution epoch. 'fixture' permits pointer substitution.
An optional fixture "aperture": {"base": int, "bytes": int, "source": str}
checks a caller-declared linear projection of the selected radio BAR offsets.
It is not a discovered board mapping. If separately recorded, an s1 input
may include "setter_trace": [[serial,entry,a0,a1,store_PC,addr,width,value],...]
for #312 and #314; s1 itself observes snapshots, not those instructions.
Hashes bind supplied files to one another, not to a device or trusted exporter.
"""

import argparse
from collections import namedtuple
from hashlib import sha256
import json
from pathlib import Path


class Reject(ValueError):
    pass


def need(ok, reason):
    if not ok:
        raise Reject(reason)


def uint(x, width=4, label='integer'):
    need(type(x) is int and 0 <= x < (1 << (8 * width)), f'invalid {label}')
    return x


def seq(x, n=None):
    return isinstance(x, list) and (n is None or len(x) == n)


def obj(x, label):
    need(isinstance(x, dict), f'invalid {label}')
    return x


def sha(data):
    return sha256(data).hexdigest()


def ea(pc, imm20, disp):
    """RV32 address of an AUIPC plus its signed displacement."""
    return (pc + (imm20 << 12) + disp) & 0xffffffff


DATA = 0x3e900000
RRO_TOP, RADIO_BUS = 0xa000, 0x20000000
IND, CIDX, ACK = RRO_TOP + 0x40, RRO_TOP + 0x40 + 8, RRO_TOP + 0x50
RING_SIZE = 0x600
B = namedtuple('Binding', 'op index offset cell register selector entry store addr command')
BIND = {
    312: B(0x18, 0, IND, 'indication_regs', 'MT_RXQ_RRO_IND_RING_BASE', 8,
           0x8400b94e, 0x8400ba76, ea(0x8400ba72, 0xba8f7, 0x2a), 'SET_WAIT_PCIE_ADDR'),
    314: B(0x13, 19, ACK, 'indication_ack', 'MT_RRO_ACK_SN_CTRL', 3,
           0x8400d5da, 0x8400d604, ea(0x8400d600, 0xba8f7, 0x10), 'SET_WAIT_TX_RING_PCIE_ADDR'),
}

# Checked projection: read and retired-store PCs, not all traffic in the call.
ENTRY = 0x8400c284
R = (0x8400c2ba, 0x8400c2c8, 0x8400c2d2, 0x8400c2d8, 0x8400c30a, 0x8400c30c,
     0x8400c402, 0x8400c494, 0x8400c4ba, 0x8400c4de)
S = (0x8400c934, 0x8400c412, 0x8400c4a0, 0x8400c4a8, 0x8400c4c8, 0x8400c4e0, 0x8400c4e6)

PROVENANCE = {
    'capture': 's1:19-49,55-59,84-86,102-107: u32 LE cells, reply comparison and anchor hashes',
    'wire_tuples': 'User continuation reference #312/#314; no raw reply bytes in catalogue',
    '312': 's4:153-164,329-337; s5:91-106,555; s8:15-38,65-77,161-167 (case 8)',
    '314': 's4:171-176 (not the selector 2 path at 62-63); s5:91-93,134-136; s7:17-25,38-49 (case 3)',
    'input': 's9:48-66,358-405,935-939: ring data pointer, index, generation, two dwords',
    'completion': 's9:310-346,416-425,475-487,518-558: per-four/tail ACK, index, signed-byte CIDX threshold',
    'aperture': 's8:42-54,106-112; s6:71-102,119-140: selector 15 initializes +0xa040+8, not +0xa040',
    'fixture': 's2:19,116-122,166-181,193-212,244-249: substituted ports and separate host producer',
    'host': 's3:27-28,68-73,85-93,113-119,141-155: DT, IRQ registration and RX regmap bits',
}


def decode(raw, layout):
    obj(layout, 'layout')
    size = uint(layout.get('bytes'), label='request size')
    endian = layout.get('endian')
    need(len(raw) == size and endian in ('little', 'big') and
         isinstance(layout.get('source'), str) and layout['source'].strip(), 'request layout or provenance')
    used, result = set(), []
    for k in ('op', 'index', 'value'):
        field = layout.get(k)
        need(seq(field, 2), f'missing layout field {k}')
        off, width = (uint(i, label=k) for i in field)
        need(width in ((4,) if k == 'value' else (1, 2, 4)) and off + width <= size,
             f'out of range layout field {k}')
        span = set(range(off, off + width))
        need(not used & span, f'overlapping layout field {k}')
        used.update(span)
        result.append(int.from_bytes(raw[off:off + width], endian))
    return tuple(result)


def hexbytes(h):
    need(isinstance(h, str), 'missing wire bytes')
    try:
        raw = bytes.fromhex(h)
    except ValueError as exc:
        raise Reject('invalid wire hex') from exc
    need(raw.hex() == h, 'not canonical s1 wire hex')
    return raw


def check_setup(wire, owner, layout):
    rows = json.loads(wire)
    obj(owner, 'owner observation')
    need(seq(rows) and 314 <= len(rows) <= 339, 'missing selected wire rows')
    for serial, row in enumerate(rows, 1):
        need(seq(row, 4) and uint(row[0]) == serial, f'wrong wire serial at row {serial}')
        hexbytes(row[1]); uint(row[2], label='reply flags'); hexbytes(row[3])

    full = 'wire339' in owner
    anchor = 339 if full else 314
    if full:
        need(len(rows) == uint(owner.get('matched_replies')) == 339 and owner.get('hardware') is False
             and owner['wire339'] == sha(wire), 'OWNER wire/reply hash or scope mismatch')
        offsets = obj(owner.get('wire_table_offsets'), 'owner cell offsets')
        need(all(offsets.get(b.cell) == b.addr - DATA for b in BIND.values()), 'wrong owner cell offsets')
        observed = obj(owner.get('after_339'), 'after_339')
    else:
        prefix = sha(json.dumps(rows[:anchor], separators=(',', ':')).encode())
        need(uint(owner.get('serial')) == anchor and owner.get('callback_returned') is True and
             owner.get('physical') is False and owner.get('wire_prefix') == prefix,
             'through-314 wire/reply hash or scope mismatch')
        observed = obj(owner.get('observed'), 'through-314 observed cells')

    got, before, found = {}, {}, {}
    for n, b in BIND.items():
        payload = decode(hexbytes(rows[n-1][1]), layout)
        need(payload == (b.op, b.index, RADIO_BUS + b.offset), f'wrong #{n} payload for {b.register}')
        got[n] = payload
    cells = {b.cell: n for n, b in BIND.items()}
    changes = owner.get('changes')
    need(seq(changes), 'missing owner changes')
    prev = (0, 0)
    for change in changes:
        where = obj(change, 'change').get('where')
        need(where in ('wire', 'between'), 'unknown change boundary')
        on_wire = where == 'wire'
        n = uint(change.get('serial' if on_wire else 'before_serial'))
        order = (n, int(on_wire))
        need(prev < order and n <= anchor, 'out-of-order owner changes')
        prev = order
        if on_wire:
            need([change.get('request'), uint(change.get('flags'))] == rows[n-1][1:3],
                 f'#{n} change is not tied to the request/reply')
        for cell, pair in obj(change.get('changed'), 'changed cells').items():
            if cell not in cells:
                continue
            setter = cells[cell]
            need(seq(pair, 2), f'missing transition for {cell}')
            old, new = map(uint, pair)
            need(old != new and old == before.get(cell, old), f'inconsistent change chain for {cell}')
            need(n <= setter and (not on_wire or n not in BIND or n == setter), f'misbound change for {cell}')
            before[cell] = new
            if on_wire and n == setter:
                need(new == got[n][2], f'#{n} wrong {cell} pointer stored')
                found[n] = pair

    retired = owner.get('setter_trace')
    if 'setter_trace' in owner:
        need(seq(retired, 2), 'expected two native setter observations')
    out = []
    for i, (n, b) in enumerate(BIND.items()):
        addr = got[n][2]
        need(n in found and uint(observed.get(b.cell)) == addr, f'#{n} missing matching owner pointer observation')
        if retired is not None:
            rec = retired[i]
            need(seq(rec, 8) and list(map(uint, rec)) ==
                 [n, b.entry, addr, b.selector, b.store, b.addr, 4, addr], f'#{n} wrong native setter trace')
        out.append(dict(serial=n, request_hex=rows[n-1][1], payload=got[n],
                        reply_flags=rows[n-1][2], reply_hex=rows[n-1][3],
                        register=b.register, offset=b.offset, linux_index=b.selector,
                        command='WLAN_FUNC_' + b.command, observed_cell_change=found[n],
                        observed_at_anchor=observed[b.cell], cell=b.cell, cell_address=b.addr,
                        derived_setter=dict(entry=b.entry, case=b.selector, store_pc=b.store, width=4),
                        setter_trace=None if retired is None else retired[i]))
    return dict(anchor=anchor, wire_sha256=sha(wire), wire_layout=layout, bindings=out)


class Events:
    def __init__(self, rows):
        need(seq(rows), 'missing completion events')
        self.rows, self.i = rows, 0

    def take(self, kind, pc, addr, width):
        need(self.i < len(self.rows), f'missing {kind} at PC {pc:#x}')
        row = self.rows[self.i]
        self.i += 1
        need(seq(row, 5) and row[0] == kind and list(map(uint, row[1:4])) == [pc, addr, width],
             f'event {self.i}: expected {kind} PC {pc:#x}, address {addr:#x}, width {width}; got {row!r}')
        return uint(row[4], width, f'value at PC {pc:#x}')

    def read(self, pc, addr, width):
        return self.take('r', pc, addr, width)

    def store(self, pc, addr, width, expected):
        got = self.take('s', pc, addr, width)
        need(got == expected, f'PC {pc:#x}: retired value {got:#x}, expected {expected:#x}')


def project(aperture):
    obj(aperture, 'fixture aperture')
    base, span = uint(aperture.get('base')), uint(aperture.get('bytes'))
    source = aperture.get('source')
    need(base % 4 == 0 and span >= ACK + 4 and base + span <= 1 << 32 and
         isinstance(source, str) and source.strip(), 'invalid fixture aperture or provenance')
    return {k: base + off for k, off in (('ind_base', IND), ('cpu_index', CIDX), ('ack', ACK))}


def check_completion(cap):
    obj(cap, 'completion capture')
    need(uint(cap.get('entry')) == ENTRY and uint(cap.get('rc')) == 0 and
         cap.get('returned') is True and cap.get('physical') is False, 'not a returned offline indication')
    space = cap.get('space')
    need(space in ('bus', 'fixture') and (space == 'fixture' or 'aperture' not in cap), 'completion address space')
    projected = project(cap['aperture']) if 'aperture' in cap else None
    if space == 'bus':
        projected = dict(ind_base=RADIO_BUS + IND, cpu_index=RADIO_BUS + CIDX, ack=RADIO_BUS + ACK)
    ev = Events(cap.get('events'))
    r, s = ev.read, ev.store
    idx_addr = ea(0x8400c294, 0xba8f6, -0x2c0)
    gen_addr = ea(0x8400c2ce, 0xba8f8, 0x2c2)
    count_addr = ea(0x8400c4b6, 0xba8f7, 0x452)
    idx = r(R[0], idx_addr, 4)
    ring = r(R[1], ea(0x8400c2c0, 0xba8f6, 0x7e0), 4)
    gen = r(R[2], gen_addr, 1)
    desc = ring + 8 * idx
    need(idx < RING_SIZE and ring != 0 and ring % 4 == 0 and desc + 8 <= 1 << 32, 'invalid indication slot')
    dw1 = r(R[3], desc + 4, 4)
    need(gen == dw1 >> 29, 'stale indication generation')
    nxt = (idx + 1) % RING_SIZE
    if nxt == 0:
        s(S[0], gen_addr, 1, (gen + 1) & 7)
    dw0 = r(R[4], desc, 4)
    need(r(R[5], desc + 4, 4) == dw1, 'unstable indication dword')
    count, sid, first_sn = dw1 & 0x1fff, dw0 & 0xfff, (dw0 >> 16) & 0xfff
    ack = ind = None
    for done in range(1, count + 1):
        tail = done % 4 != 0
        if tail and done != count:
            continue
        cell = ea(0x8400c48c, 0xba8f8, 0x184) if tail else ea(0x8400c3fa, 0xba8f8, 0x216)
        target = r(R[7 if tail else 6], cell, 4)
        need(target != 0 and target % 4 == 0 and ack in (None, target) and
             (projected is None or target == projected['ack']), 'wrong ACK pointer (not host producer)')
        ack = target
        s(S[2 if tail else 1], ack, 4, (((first_sn + done - 1) & 0xfff) << 16) | sid)
    s(S[3], idx_addr, 4, nxt)
    old_counter = r(R[8], count_addr, 1)
    counter = (old_counter + 1) & 0xff
    s(S[4], count_addr, 1, counter)
    if counter & 0x80:
        ind = r(R[9], ea(0x8400c4d6, 0xba8f6, 0x5c6), 4)
        need(ind != 0 and ind % 4 == 0 and ind + 12 <= 1 << 32 and
             (ack is None or not ind <= ack <= ind + 8) and
             (projected is None or ind == projected['ind_base']), 'wrong indication register base (not CPU-index)')
        s(S[5], ind + 8, 4, RING_SIZE - 1 if nxt == 0 else nxt - 1)
        s(S[6], count_addr, 1, 0)
    need(ev.i == len(ev.rows), 'unexpected extra event in indication projection')
    return dict(space=space, aperture=cap.get('aperture'), projected=projected,
                slot=dict(ring=ring, address=desc, index=idx, gen=gen, dw0=dw0, dw1=dw1),
                count=count, old_counter=old_counter, observed_ack_pointer=ack,
                observed_ind_register_base=ind, retired=[row for row in ev.rows if row[0] == 's'])


def prove(wire, owner, layout, completion=None):
    setup = check_setup(wire, owner, layout)
    dt_base, dt_bytes = 0x1e900000, 0x313000
    return dict(setup=setup, scope='setup-only' if completion is None else 'setup + offline completion',
                completion=None if completion is None else check_completion(completion),
                radio=dict(bus_base=RADIO_BUS, bus_ind_base=RADIO_BUS + IND, bus_cpu_index=RADIO_BUS + CIDX,
                           bus_ack=RADIO_BUS + ACK, aperture_offsets=dict(ind_base=IND, cpu_index=CIDX, ack=ACK),
                           cold_selector15_init=dict(offset=CIDX, width=4, value=RING_SIZE - 1)),
                host_rx=dict(dt_base=dt_base, dt_bytes=dt_bytes, end_exclusive=dt_base + dt_bytes,
                             fixture_rx0_producer_offset=0x188, status_address=None, mask_address=None,
                             routes=[dict(rx=i, selected_dt_index=9+i, spi=118+i, gic_intid=118+i+32,
                                          dt_trigger=4, regmap_bit=16+i, bit_mask=1 << (16+i)) for i in range(2)],
                             missing_mapping='Provider/native MMIO-to-host aperture mapping and STATUS/MASK offsets; '
                                             'no verified latch/routing edge from the radio completion or host producer '
                                             'to those regmap bits.'),
                electrical_irq_observed=False, provenance=PROVENANCE)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ('wire', 'owner', 'layout'):
        p.add_argument(name, type=Path)
    p.add_argument('--completion', type=Path)
    a = p.parse_args()
    try:
        paths = {k: v for k, v in vars(a).items() if v is not None}
        raw = {k: v.read_bytes() for k, v in paths.items()}
        cap = obj(json.loads(raw['completion']), 'completion') if 'completion' in raw else None
        result = prove(raw['wire'], json.loads(raw['owner']), json.loads(raw['layout']), cap)
        result['input_sha256'] = {k: sha(v) for k, v in raw.items()}
    except (OSError, ValueError) as exc:
        p.exit(1, f'rejected: {exc}\n')
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()

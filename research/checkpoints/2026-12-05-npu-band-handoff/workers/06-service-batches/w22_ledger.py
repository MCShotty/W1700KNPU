"""Predict and check an ordered W22 transaction, without interpreting instructions."""
import argparse
from dataclasses import asdict
from itertools import zip_longest
import json

import w22_oracle as w


def expected(case, helpers):
    """Plan counts from the initial fixture, not from the observed branch trace.

    The native-call operands and each write are then predicted from ordinal,
    circular position, and the semantic field values used to seed memory.
    """
    assert helpers in ('fixed', 'native')
    native = helpers == 'native'
    ring, band = case.ring, case.band
    quota = min(case.budget, 128)
    candidates = min(case.ready, quota)
    handoffs = min(candidates, case.free_ids, case.room[band] - 1)
    empty = handoffs < candidates and handoffs == case.free_ids
    pending = handoffs < candidates and not empty
    advanced = handoffs + int(empty)
    attempted = advanced + int(pending)
    pop_origin = 'original-pop'
    fwd_origin, pub_origin = f'{helpers}-handoff', f'{helpers}-publish'
    events = []

    def say(kind, origin, pc, *words):
        events.append(w.Event(kind, origin, pc, words))

    def write(origin, pc, address, width, value):
        say('write', origin, pc, address, width, value)

    def read(origin, pc, address, width, value):
        say('read', origin, pc, address, width, value)

    def publication(end, full):
        last = (case.rx_start + end - 1) % w.RX_N
        successful = min(end, handoffs) - (end - (8 if full else end % 8))
        slot_pc = 0x84009f54 if full else (0x84009f8c if last == 1023 else 0x84009fc2)
        if full:
            read('body', 0x84009f4c, w.BAND_OUT, 1, band)
        write('body', slot_pc, w.RX_PUB + 16*ring, 4, last)
        if not full and not successful:
            return
        if not full:
            read('body', 0x84009f96, w.BAND_OUT, 1, band)
        site = w.EIGHT_SITE if full else w.TAIL_SITE
        index = (case.tx_start + min(end, handoffs)) % w.TX_N[band]
        say('publish-enter', 'edge', w.PUBLISH, site, site+4, band, successful, index)
        if native:
            read(pub_origin, (0x8400f1c4, 0x8400f1e2)[band], w.TX_NEXT[band], 2, index)
        pc = (0x8400f1c8, 0x8400f1e6)[band] if native else w.PUBLISH
        write(pub_origin, pc, w.CTRL[band] + 8, 4, index)
        say('publish-return', pub_origin, site + 4)

    write('body', 0x84009de0, w.BAND_OUT, 1, 0)
    for ordinal in range(attempted):
        rx_index = (case.rx_start + ordinal) % w.RX_N
        desc = w.RX[ring] + 32*rx_index
        source = ring*w.RX_N + rx_index
        pointer = w.POOL + source*w.BLOCK
        length, tag, route, flag, hint = w.fields(ordinal)
        read('body', 0x84009e2e, desc+4, 4, 0x80000000 + length)
        write('body', 0x84009e66, w.STAT[ring] + 0x104, 4, w.CREDIT0[ring] + ordinal+1)
        read('body', 0x84009e6e, desc+8, 4, pointer)

        # Even the attempt with no grant runs the original pop and replaces the RX slot.
        rd = (w.id_start(case) + ordinal) % w.ID_N
        bound = (w.id_start(case) + case.free_ids + 1) % w.ID_N
        say('pop-enter', 'edge', w.POP, w.POP_SITE, w.POP_SITE+4)
        say('csr', 'hart-model', w.POP, w.HART_CSR, w.HART)
        write(pop_origin, 0x84004c40, w.SEM_ACQ, 4, (w.HART << 8) | 0x40)
        read(pop_origin, 0x84004c44, w.SEM_RD, 4, w.READBACK)
        read(pop_origin, 0x84004c4a, w.ID_RD, 2, rd)
        read(pop_origin, 0x84004c52, w.ID_LIMIT, 4, w.ID_N)
        read(pop_origin, 0x84004c72, w.ID_BOUND, 2, bound)
        if empty and ordinal == handoffs:
            write(pop_origin, 0x84004cba, w.STAT[2] + 0x54, 4, w.POP_EMPTY0 + 1)
            write(pop_origin, 0x84004cc6, w.SEM_REL, 4, w.HART << 8)
            say('pop-return', pop_origin, w.POP_SITE+4, w.POP_RETS[1], w.U32)
            write('body', 0x84009f30, w.STAT[ring] + 0x54, 4, w.RX_MISS0[ring] + 1)
            write('body', 0x84009f3a, w.MISS, 4, w.MISS0 + 1)
            write('body', 0x84009f3e, desc + 4, 4, w.BLOCK)
        else:
            replacement = w.id_at(rd)
            write(pop_origin, 0x84004c84, w.ID_COUNT, 4, w.POP_COUNT0 + ordinal+1)
            write(pop_origin, 0x84004c8e, w.STAT[2] + 0x50, 4, w.POP_OK0 + ordinal+1)
            read(pop_origin, 0x84004c9a, w.IDS + 2*rd, 2, replacement)
            write(pop_origin, 0x84004ca2, w.ID_RD, 2, (rd+1) % w.ID_N)
            write(pop_origin, 0x84004cb0, w.SEM_REL, 4, w.HART << 8)
            say('pop-return', pop_origin, w.POP_SITE+4, w.POP_RETS[0], replacement)
            encoded = 0x80000000 + (w.POOL + replacement*w.BLOCK) % (1 << 30)
            write('body', 0x84009e9e, desc + 8, 4, encoded)
            write('body', 0x84009eaa, desc + 4, 4, w.BLOCK)

            cap = w.TX_N[band]
            tx_index = (case.tx_start + ordinal) % cap
            successor = (tx_index + 1) % cap
            bb = band if ordinal else 0
            next_owner = w.TX_FREE if ordinal + 1 < case.room[band] else w.TX_OUTSTANDING
            say('handoff-enter', 'edge', w.HANDOFF, w.FWD_SITE, w.FWD_SITE+4,
                pointer, length, source, desc+16, w.BAND_OUT, band, tx_index,
                w.TX_FREE, next_owner, bb)
            if pending and ordinal == handoffs:
                say('pending', 'boundary', w.HANDOFF, rx_index, case.rx_start)
                return tuple(events), ('pending-next-handoff', w.HANDOFF, w.FWD_SITE+4, None)

            dst, cmd = w.TX[band] + 16*tx_index, w.CMD[band] + 128*tx_index
            if native:
                read(fwd_origin, (0x8400f278, 0x8400f2f0)[band], w.TX_NEXT[band], 2, tx_index)
            def fwd_write(pc, address, width, value):
                write(fwd_origin, pc if native else w.HANDOFF, address, width, value)

            fwd_write((0x8400f286, 0x8400f2fe)[band], w.BAND_OUT, 1, band)
            if native:
                read(fwd_origin, (0x8400f28c, 0x8400f304)[band], dst+4, 4, w.TX_FREE)
                read(fwd_origin, (0x8400f34e, 0x8400f380)[band], w.TX[band]+16*successor+4, 4, w.TX_FREE)
            fwd_write(0x8400f3ae, cmd + 0x24, 4, 0x210000 + 256*tag + hint)
            fwd_write(0x8400f3b6, cmd + 0x20, 4, 65536*source + 0x180 + 4*flag)
            fwd_write(0x8400f3ca, cmd + 0x28, 4, 65536*(0xfff if route == 0x7ff else route) + 8)
            fwd_write(0x8400f3da, cmd + 0x30, 4, pointer)
            fwd_write(0x8400f3de, cmd + 0x34, 4, length)
            fwd_write(0x8400f3e8, dst, 4, cmd % (1 << 29))
            fwd_write(0x8400f3ea, dst + 8, 4, 0)
            fwd_write(0x8400f3ee, dst + 4, 4, w.TX_OUTSTANDING)
            if native:
                read(fwd_origin, 0x8400f3f0, dst+4, 4, w.TX_OUTSTANDING)
                read(fwd_origin, (0x8400f4c8, 0x8400f4ea)[band], w.TX_NEXT[band], 2, tx_index)
            increment = (0x8400f4de, 0x8400f500)[band]
            wrap = (0x8400f520, 0x8400f514)[band]
            fwd_write(increment if successor else wrap, w.TX_NEXT[band], 2, successor)
            say('handoff-return', fwd_origin, w.FWD_SITE+4, 0, band)

        if (ordinal + 1) % 8 == 0:
            publication(ordinal + 1, True)

    cursor = (case.rx_start + advanced) % w.RX_N
    if not empty and candidates < quota:
        read('body', 0x84009e2e, w.RX[ring] + 32*cursor + 4, 4, w.BLOCK)
    if advanced % 8:
        publication(advanced, False)
    write('body', 0x84009ef4, w.CURSOR + 4*ring, 4, cursor)
    result = int(advanced != 0)
    say('return', 'body', w.END, result)
    return tuple(events), ('returned', w.END, w.END, result)


def verify(trace):
    """Check ordered events, terminal edge and full tracked bytes against the plan."""
    assert trace.code_sha256 == w.PIN, 'trace not from the pinned W22 image'
    want, terminal = expected(trace.case, trace.helpers)
    for i, (observed, predicted) in enumerate(zip_longest(trace.events, want)):
        if observed != predicted:
            raise AssertionError(f'{trace.case.name}/{trace.helpers} event {i}:\n'
                                 f'  observed  {observed!r}\n  predicted {predicted!r}')
    observed_end = trace.stop, trace.pc, trace.ra, trace.result
    if observed_end != terminal:
        raise AssertionError(f'terminal mismatch: observed {observed_end!r}, predicted {terminal!r}')
    final = w.seed(trace.case)
    for event in want:
        if event.kind == 'write':
            w.put(final, *event.words)
    assert set(trace.memory) == {a for a, _ in w.SNAPSHOT}, 'wrong set of snapshots'
    for base, size in w.SNAPSHOT:
        data, off = w.slot(final, base, size)
        got, want_bytes = trace.memory[base], data[off:off+size]
        if got != want_bytes:
            diff = next(i for i, pair in enumerate(zip_longest(got, want_bytes)) if pair[0] != pair[1])
            raise AssertionError(f'{trace.case.name}/{trace.helpers}: byte mismatch at {base+diff:#x}')
    return trace


def report(trace):
    """Summarize only transaction facts in the synthetic RV32 run."""
    rx_pub = w.RX_PUB + 16*trace.case.ring
    events = trace.events
    return {
        'code_sha256': trace.code_sha256, 'case': trace.case.name, 'helpers': trace.helpers,
        'stop': trace.stop, 'pc': trace.pc, 'ra': trace.ra, 'service_result': trace.result,
        'body_credits': sum(e.kind == 'write' and e.pc == 0x84009e66 for e in events),
        'original_pop_returns': sum(e.kind == 'pop-return' for e in events),
        'handoff_returns': sum(e.kind == 'handoff-return' for e in events),
        'rx_last_slot_publications': [{'pc': e.pc, 'last_slot': e.words[2]} for e in events
                                      if e.kind == 'write' and e.words[0] == rx_pub],
        'band_publications': [{'call_site': e.words[0], 'band': e.words[2],
                               'caller_count': e.words[3], 'next_index': e.words[4]}
                              for e in events if e.kind == 'publish-enter'],
        'rx_cursors': [trace.read(w.CURSOR+4*r) for r in (0, 1)],
        'band_cpu_indices': [trace.read(a, 2) for a in w.TX_NEXT],
        'pending_local_cursor': next((e.words[0] for e in events if e.kind == 'pending'), None),
        'physical': False, 'device_irq': False, 'packet_completion': False,
    }


def main():
    choices = w.cases()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--code', help='local CODE path; otherwise W23_PARENT')
    parser.add_argument('--case', choices=choices, help='one fixture; otherwise all')
    parser.add_argument('--helpers', choices=('native', 'fixed'), default='native')
    parser.add_argument('--events', action='store_true', help='include ordered event records')
    args = parser.parse_args()
    image = w.load_code(args.code)
    results = []
    for case in [choices[args.case]] if args.case else choices.values():
        trace = verify(w.run(image, case, args.helpers))
        row = report(trace)
        if args.events:
            row['events'] = [asdict(e) for e in trace.events]
        results.append(row)
    print(json.dumps(results, indent=2))


if __name__ == '__main__':
    main()

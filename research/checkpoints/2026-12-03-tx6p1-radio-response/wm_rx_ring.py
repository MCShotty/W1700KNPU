"""Callback-only model of one MT7996 WFDMA RX completion."""

import struct

_DONE = 1 << 31
_LAST_SEC0 = 1 << 30


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _disjoint(a, size_a, b, size_b):
    return a + size_a <= b or b + size_b <= a


def complete_event(q, length, seq, status, *, read, host_bytes, device_write, reg_write, event_id=4):
    """Complete the live tail slot without advancing the host queue."""
    n, capacity = 512, 2368
    _require(q['n'] == n and q['buf'] == capacity, 'unsupported RX ring or buffer size')
    _require(type(length) is int and length in (40, 41, 43, 44), 'unsupported event length')
    _require(type(seq) is int and 1 <= seq <= 15, 'sequence must be in 1..15')
    _require(type(event_id) is int and event_id in (1, 4), 'unsupported modeled legacy event')
    if length >= 41:
        _require(type(status) is int and 0 <= status <= 255, 'status must fit in a byte')
    _require(all(callable(cb) for cb in (read, host_bytes, device_write, reg_write)),
             'invalid fixture callbacks')

    queue, desc, desc_dma, entries, bar = (q[k] for k in ('q', 'desc', 'dma', 'entry', 'bar'))
    ring_size = n * 16
    regions = ((queue, 128), (desc, ring_size), (desc_dma, ring_size), (entries, n * 40))
    _require(all(type(base) is int and 0 < base <= (1 << 64) - size
                 for base, size in regions), 'invalid ring addresses')
    cpu_storage = ((queue, 128), (desc, ring_size), (entries, n * 40))
    _require(all(_disjoint(a, sa, b, sb) for i, (a, sa) in enumerate(cpu_storage)
                 for b, sb in cpu_storage[i + 1:]), 'overlapping queue storage')
    _require(type(bar) is int and bar >= 0, 'invalid WFDMA BAR offset')
    _require(read(queue + 16, 8) == entries and read(queue + 32, 8) == desc
             and read(queue + 104, 8) == desc_dma and read(queue + 56, 4) == capacity,
             'descriptor or entry storage does not match the live queue')
    head, tail = read(queue + 42, 2), read(queue + 44, 2)
    ndesc, queued = read(queue + 48, 4), read(queue + 52, 4)
    _require(ndesc == n and 0 <= head < n and 0 <= tail < n and 1 <= queued < n
             and head == (tail + queued) % n,
             'invalid live RX ring state')
    _require(read(queue + 62, 1) == 0, 'unsupported RX buffer offset')

    entry = entries + tail * 40
    cpu_page, dma_page = read(entry, 8), read(entry + 16, 8)
    for page, ring in ((cpu_page, desc), (dma_page, desc_dma)):
        _require(0 < page <= (1 << 32) - capacity
                 and _disjoint(page, capacity, ring, ring_size),
                 'RX buffer is out of range or overlaps the descriptor ring')

    slot_cpu, slot_dma = desc + tail * 16, desc_dma + tail * 16
    ctrl_cpu, ctrl_dma = slot_cpu + 4, slot_dma + 4
    _require(all(_disjoint(cpu_page, capacity, base, size) for base, size in cpu_storage),
             'RX buffer overlaps live queue storage')
    buf0, ctrl, buf1, info = (read(slot_cpu + off, 4) for off in (0, 4, 8, 12))
    _require(buf0 == dma_page, 'descriptor does not point to the posted DMA buffer')
    _require(not (ctrl & _DONE), 'RX descriptor is already done')
    # This ordinary WM posting comes from mt76_dma_add_rx_buf, before completion.
    posted = read(entry + 32, 2)
    _require(buf1 == info == 0 and ctrl == posted << 16, 'unsupported RX descriptor path')
    _require(length <= posted <= capacity, 'invalid posted RX capacity')

    payload = bytearray(length)  # Option and byte 43, when present, stay zero.
    struct.pack_into('<I', payload, 0, (7 << 27) | length)
    struct.pack_into('<H', payload, 32, length - 32)
    payload[36], payload[37] = event_id, seq
    if length >= 41:
        payload[40] = status
    data = bytes(payload)
    completion = struct.pack('<I', _DONE | _LAST_SEC0 | (length << 16))
    next_index = (tail + 1) % n

    device_write(dma_page, data)
    device_write(ctrl_dma, completion)
    reg_write(bar + 12, next_index)

    observed_payload = host_bytes(cpu_page, length)
    observed_ctrl = host_bytes(ctrl_cpu, 4)
    if observed_payload != data or observed_ctrl != completion:
        raise RuntimeError('DMA completion is not visible through the CPU aliases')
    return dict(index=tail, cpu_page=cpu_page, dma_page=dma_page,
                descriptor_dma=slot_dma, length=length, next_index=next_index,
                origin='modeled')

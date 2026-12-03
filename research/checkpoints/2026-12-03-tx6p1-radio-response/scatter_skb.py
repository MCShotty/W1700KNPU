'''Scatter skb payload bookkeeping for an offline TX replay.'''

from dataclasses import dataclass

_PAGE, _HEADROOM, _SKB_SIZE = 4096, 64, 256
_LEN, _TAIL, _END, _HEAD, _DATA = 112, 184, 188, 192, 200
_FIELDS = ((_LEN, 4), (_TAIL, 4), (_END, 4), (_HEAD, 8), (_DATA, 8))
_NEW, _FILLED, _MAPPED = range(3)


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _align_up(size, alignment):
    return (size + alignment - 1) // alignment * alignment


def _region(base, size, alignment=1):
    if not _is_int(base) or not 0 < base <= (1 << 64) - size or base % alignment:
        raise ValueError('invalid address span')
    return base, base + size


def _overlap(a, b):
    return a[0] < b[1] and b[0] < a[1]


@dataclass
class _Slot:
    cpu: int
    dma: int
    length: int
    end: int
    state: int = _NEW


class ScatterSkbs:
    '''Manage live payload skbs using memory callbacks with byte widths.'''

    def __init__(self, alloc_obj, alloc_span, read, write):
        self._alloc_obj = alloc_obj
        self._alloc_span = alloc_span
        self._read = read
        self._write = write
        self._slots = {}
        self._by_data = {}
        self._cpu_regions = []
        self._dma_regions = []

    def allocate(self, payload_length):
        if not _is_int(payload_length) or not 1 <= payload_length <= _PAGE:
            raise ValueError('payload length must be an integer in 1..4096')
        end = _align_up(_HEADROOM + payload_length, _HEADROOM)
        # Track all guaranteed pages, including padding beyond skb->end.
        span_size = _align_up(end, _PAGE)
        pair = self._alloc_span(end)
        try:
            cpu, dma = pair
        except (TypeError, ValueError):
            raise ValueError('alloc_span must return two addresses') from None
        cpu_region = _region(cpu, span_size, _PAGE)
        dma_region = _region(dma, span_size, _PAGE)
        if any(_overlap(cpu_region, other) for other in self._cpu_regions):
            raise ValueError('CPU backing overlaps a live allocation')
        if any(_overlap(dma_region, other) for other in self._dma_regions):
            raise ValueError('DMA backing overlaps a live allocation')
        skb = self._alloc_obj(_SKB_SIZE)
        obj_region = _region(skb, _SKB_SIZE)
        if _overlap(obj_region, cpu_region) or any(
            _overlap(obj_region, other) for other in self._cpu_regions
        ):
            raise ValueError('skb metadata overlaps a CPU region')

        for (offset, width), value in zip(_FIELDS, (0, 0, end, cpu, cpu)):
            self._write(skb + offset, value, width)
        self._slots[skb] = _Slot(cpu, dma, payload_length, end)
        self._by_data[cpu + _HEADROOM] = skb
        self._cpu_regions.extend((cpu_region, obj_region))
        self._dma_regions.append(dma_region)
        return skb

    def _slot(self, skb):
        if not _is_int(skb) or skb not in self._slots:
            raise ValueError('unknown scatter skb')
        return self._slots[skb]

    def _verify_fields(self, skb, slot, length):
        expected = (length, _HEADROOM + length, slot.end,
                    slot.cpu, slot.cpu + _HEADROOM)
        actual = tuple(self._read(skb + offset, width) for offset, width in _FIELDS)
        if actual != expected:
            raise ValueError('inconsistent skb fields')

    def put(self, skb, length):
        slot = self._slot(skb)
        if slot.state != _NEW or not _is_int(length) or length != slot.length:
            raise ValueError('invalid skb put state or length')
        self._verify_fields(skb, slot, 0)
        self._write(skb + _TAIL, _HEADROOM + slot.length, 4)
        self._write(skb + _LEN, slot.length, 4)
        slot.state = _FILLED
        return slot.cpu + _HEADROOM

    def map(self, skb, page_cpu_base, page_offset, dma_len, direction):
        slot = self._slot(skb)
        if slot.state != _FILLED:
            raise ValueError('skb is not ready or was already mapped')
        args = (page_cpu_base, page_offset, dma_len, direction)
        expected = (slot.cpu, _HEADROOM, slot.length, 1)
        if not all(_is_int(value) for value in args) or args != expected:
            raise ValueError('invalid TX mapping arguments')
        self._verify_fields(skb, slot, slot.length)
        slot.state = _MAPPED
        return slot.cpu + _HEADROOM, slot.dma + _HEADROOM, slot.length

    def locate(self, data_cpu):
        '''Find a live skb by its exact, fixed payload start.'''
        return self._by_data.get(data_cpu) if _is_int(data_cpu) else None

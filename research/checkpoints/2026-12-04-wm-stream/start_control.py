_U64_LIMIT = 1 << 64
_PAGE_SIZE = 4096
_SKB_SIZE = 256
_RECORD_SIZE = 72
_HEADROOM = 64
_BODY_SIZE = 8


def _check_span(base, size, alignment=1):
    if (
        type(base) is not int
        or not 0 < base <= _U64_LIMIT - size
        or base % alignment != 0
    ):
        raise ValueError('invalid address span')


def _fields(cpu, length, tail, data_offset=0):
    return (
        (112, length, 4),
        (184, tail, 4),
        (188, 256, 4),
        (192, cpu, 8),
        (200, cpu + data_offset, 8),
    )


class StartControl:
    '''Validate one offline metadata record using injected memory callbacks.'''

    def __init__(self, alloc_obj, alloc_page, read, write):
        self._alloc_obj = alloc_obj
        self._alloc_page = alloc_page
        self._read = read
        self._write = write
        self._state = 'new'
        self._skb = self._cpu = self._dma = None

    def allocate(self, requested):
        if type(requested) is not int or requested != _RECORD_SIZE or self._state != 'new':
            raise ValueError('expected a single 72-byte allocation')
        skb = self._alloc_obj(_SKB_SIZE)
        _check_span(skb, _SKB_SIZE)
        page = self._alloc_page()
        try:
            cpu, dma = page
        except (TypeError, ValueError):
            raise ValueError('expected two page bases') from None
        _check_span(cpu, _PAGE_SIZE, _PAGE_SIZE)
        _check_span(dma, _PAGE_SIZE, _PAGE_SIZE)
        # DMA addresses are separate from the CPU address space.
        if skb < cpu + _PAGE_SIZE and cpu < skb + _SKB_SIZE:
            raise ValueError('metadata and CPU page overlap')

        for offset, value, width in _fields(cpu, 0, 0):
            self._write(skb + offset, value, width)
        self._skb, self._cpu, self._dma = skb, cpu, dma
        self._state = 'allocated'
        return skb

    def _expect(self, skb, state, length, tail, data_offset=0):
        if type(skb) is not int or skb != self._skb or self._state != state:
            raise ValueError('unexpected metadata ID or operation order')
        for offset, expected, width in _fields(self._cpu, length, tail, data_offset):
            actual = self._read(skb + offset, width)
            if type(actual) is not int or actual != expected:
                raise ValueError(f'unexpected metadata field at offset {offset}')

    def put(self, skb, amount):
        if type(amount) is not int or amount != _BODY_SIZE:
            raise ValueError('put requires 8 bytes')
        self._expect(skb, 'allocated', 0, _HEADROOM, _HEADROOM)
        self._write(skb + 112, _BODY_SIZE, 4)
        self._write(skb + 184, _RECORD_SIZE, 4)
        self._state = 'put'
        return self._cpu + _HEADROOM

    def push(self, skb, amount):
        if type(amount) is not int or amount != _HEADROOM:
            raise ValueError('push requires 64 bytes')
        self._expect(skb, 'put', _BODY_SIZE, _RECORD_SIZE, _HEADROOM)
        self._write(skb + 200, self._cpu, 8)
        self._write(skb + 112, _RECORD_SIZE, 4)
        self._state = 'pushed'
        return self._cpu

    def mapping(self, skb):
        self._expect(skb, 'pushed', _RECORD_SIZE, _RECORD_SIZE)
        self._state = 'mapped'
        return self._cpu, self._dma, _RECORD_SIZE

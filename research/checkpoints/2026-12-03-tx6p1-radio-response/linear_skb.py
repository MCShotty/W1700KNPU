PAGE = 4096
_OBJ_SIZE, _CAPACITY, _HEADER = 256, 256, 64
_LEN, _TAIL, _END, _HEAD, _DATA = 112, 184, 188, 192, 200


def _fits(base, size, minimum=1):
    return type(base) is int and minimum <= base <= (1 << 64) - size


def _overlap(a, size_a, b, size_b):
    return a < b + size_b and b < a + size_a


class TxSkbs:
    '''Linear TX buffers retained for one fixture. Callback widths are in bytes.'''

    def __init__(self, alloc_obj, alloc_page, read, write):
        self._alloc_obj = alloc_obj
        self._alloc_page = alloc_page
        self._read = read
        self._write = write
        self._live = {}
        self._mapped = set()

    def allocate(self, requested):
        if not isinstance(requested, int) or requested not in (68, 76):
            raise ValueError('WM command must be 68 or 76 bytes')
        skb = self._alloc_obj(_OBJ_SIZE)
        cpu, dma = self._alloc_page()
        if not (_fits(skb, _OBJ_SIZE) and _fits(cpu, PAGE) and _fits(dma, PAGE)
                and not (cpu | dma) % PAGE):
            raise ValueError('invalid allocation address')
        regions = ((skb, _OBJ_SIZE), (cpu, PAGE))
        if _overlap(*regions[0], *regions[1]):
            raise ValueError('skb overlaps its data page')
        for other, (other_cpu, other_dma, other_size) in self._live.items():
            old = ((other, _OBJ_SIZE), (other_cpu, PAGE))
            if (_overlap(dma, PAGE, other_dma, PAGE)
                    or any(_overlap(*a, *b) for a in regions for b in old)):
                raise ValueError('allocator reused a live address range')

        write = self._write
        write(skb + _END, _CAPACITY, 4)
        write(skb + _HEAD, cpu, 8)
        write(skb + _DATA, cpu, 8)
        write(skb + _LEN, 0, 4)
        write(skb + _TAIL, 0, 4)
        self._live[skb] = cpu, dma, requested
        return skb

    def _unmapped(self, skb):
        if not isinstance(skb, int) or skb not in self._live:
            raise ValueError('unknown skb')
        if skb in self._mapped:
            raise ValueError('skb is already mapped')
        return self._live[skb]

    def _layout(self, skb, cpu):
        read = self._read
        length = read(skb + _LEN, 4)
        tail = read(skb + _TAIL, 4)
        end = read(skb + _END, 4)
        head = read(skb + _HEAD, 8)
        data = read(skb + _DATA, 8)
        start = data - cpu
        if (head != cpu or end != _CAPACITY or not 0 <= start <= tail <= end
                or length != tail - start):
            raise ValueError('inconsistent linear skb fields')
        return data, tail, length

    def put_tail(self, skb, length):
        cpu, _, requested = self._unmapped(skb)
        data, tail, used = self._layout(skb, cpu)
        if data != cpu + _HEADER or used != 0:
            raise ValueError('put requires an empty skb with a 64-byte reserve')
        if type(length) is not int or length != requested - tail:
            raise ValueError('payload length outside request bounds')
        self._write(skb + _TAIL, tail + length, 4)
        self._write(skb + _LEN, used + length, 4)
        return cpu + tail

    def push_header(self, skb, length):
        if not isinstance(length, int) or length != _HEADER:
            raise ValueError('header must be 64 bytes')
        cpu, _, requested = self._unmapped(skb)
        data, tail, used = self._layout(skb, cpu)
        data -= length
        if data != cpu or tail != requested:
            raise ValueError('invalid headroom or request bounds')
        self._write(skb + _DATA, data, 8)
        self._write(skb + _LEN, used + length, 4)
        return data

    def by_data(self, va):
        # The driver writes the reserve directly, so read the current pointer.
        if isinstance(va, int):
            for skb, (cpu, _, _) in self._live.items():
                if (cpu <= va <= cpu + _CAPACITY
                        and self._read(skb + _DATA, 8) == va):
                    return skb
        return None

    def mapping(self, skb):
        cpu, dma, requested = self._unmapped(skb)
        if self._layout(skb, cpu) != (cpu, requested, requested):
            raise ValueError('skb is not a complete linear WM command')
        self._mapped.add(skb)
        return cpu, dma, requested

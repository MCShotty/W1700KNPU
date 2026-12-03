'''A bounded view of a guest-owned intrusive skb queue.'''

_CAPACITY = 4
_SPAN = 24
_MAX_START = (1 << 64) - _SPAN


def _check_pointer(ptr):
    if not isinstance(ptr, int) or not 0 < ptr <= _MAX_START or ptr % 8:
        raise ValueError('invalid guest pointer')


class GuestSkbQueue:
    def __init__(self, read, write, head):
        self._read = read
        self._write = write
        self._head = head

    def _load(self, address, width):
        try:
            value = self._read(address, width)
        except Exception as exc:
            raise ValueError(f'guest read failed at {address:#x}') from exc
        if not isinstance(value, int) or not 0 <= value < (1 << (8 * width)):
            raise ValueError(f'invalid guest value at {address:#x}')
        return value

    def _store(self, address, value, width):
        try:
            self._write(address, value, width)
        except Exception as exc:
            raise ValueError(f'guest write failed at {address:#x}') from exc

    def _check_node(self, ptr, nodes):
        _check_pointer(ptr)
        if abs(ptr - self._head) < _SPAN or any(abs(ptr - p) < _SPAN for p in nodes):
            raise ValueError('overlapping skb or queue head')

    def validate(self):
        h = self._head
        _check_pointer(h)
        count = self._load(h + 16, 4)
        if count > _CAPACITY:
            raise ValueError('queue exceeds capacity')
        node = self._load(h, 8)
        tail = self._load(h + 8, 8)
        nodes = []
        prev = h
        for _ in range(count):
            self._check_node(node, nodes)
            if self._load(node + 8, 8) != prev:
                raise ValueError('broken skb backward link')
            nodes.append(node)
            prev, node = node, self._load(node, 8)
        if node != h or tail != prev:
            raise ValueError('inconsistent queue length or tail')
        return tuple(nodes)

    def append(self, ptr):
        nodes = self.validate()
        if len(nodes) == _CAPACITY:
            raise ValueError('queue is full')
        self._check_node(ptr, nodes)
        if self._load(ptr, 8) or self._load(ptr + 8, 8):
            raise ValueError('skb already has links')
        h = self._head
        tail = nodes[-1] if nodes else h
        self._store(ptr, h, 8)
        self._store(ptr + 8, tail, 8)
        self._store(tail, ptr, 8)
        self._store(h + 8, ptr, 8)
        self._store(h + 16, len(nodes) + 1, 4)

    def pop(self):
        nodes = self.validate()
        if not nodes:
            return 0
        h = self._head
        ptr = nodes[0]
        successor = nodes[1] if len(nodes) > 1 else h
        self._store(h, successor, 8)
        self._store(successor + 8, h, 8)
        self._store(ptr, 0, 8)
        self._store(ptr + 8, 0, 8)
        self._store(h + 16, len(nodes) - 1, 4)
        return ptr

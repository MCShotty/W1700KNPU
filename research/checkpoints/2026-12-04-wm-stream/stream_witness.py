from collections import deque


_POST_FIELDS = frozenset({'slot', 'skb', 'dma', 'length', 'sha256'})
_STEP_FIELDS = frozenset({'post', 'consumer', 'tail', 'queued', 'unmaps', 'frees', 'cleared'})


def _require_fields(row, fields, name):
    if (
        type(row) is not dict
        or any(type(key) is not str for key in row)
        or row.keys() != fields
    ):
        raise ValueError(f'{name} has invalid fields')


def verify(initial, steps, *, ring_size):
    '''Check recorded FIFO bookkeeping without establishing physical completion.'''
    if type(ring_size) is not int or ring_size < 3:
        raise ValueError('ring_size must be an integer at least 3')
    capacity = ring_size - 2
    if type(initial) is not list or not 1 <= len(initial) <= capacity:
        raise ValueError('initial must be a nonempty list within capacity')
    if type(steps) is not list or not steps:
        raise ValueError('steps must be a nonempty list')

    pending = deque()
    seen_skbs = set()
    dma_ranges = []
    next_slot = 0

    def publish(row):
        nonlocal next_slot
        _require_fields(row, _POST_FIELDS, 'post')
        slot = row['slot']
        if type(slot) is not int or slot != next_slot:
            raise ValueError('post is not at the next producer slot')
        if len(pending) >= capacity:
            raise ValueError('publish would exceed capacity before release')

        skb, dma, length = row['skb'], row['dma'], row['length']
        if any(type(n) is not int or n <= 0 for n in (skb, dma, length)):
            raise ValueError('skb, dma and length must be positive integers')
        digest = row['sha256']
        if (
            type(digest) is not str
            or len(digest) != 64
            or any(ch not in '0123456789abcdef' for ch in digest)
        ):
            raise ValueError('sha256 must be 64 lowercase hexadecimal characters')
        if skb in seen_skbs:
            raise ValueError('skb is reused')
        seen_skbs.add(skb)
        dma_ranges.append((dma, dma + length))

        # Pending slots form a contiguous interval shorter than the ring and
        # ending just before next_slot, so this append cannot overwrite one.
        pending.append((slot, skb, dma, length))
        next_slot = (slot + 1) % ring_size
        return slot

    for row in initial:
        publish(row)
    initial_count = len(pending)
    peak = initial_count
    retired = wraps = 0

    for step in steps:
        _require_fields(step, _STEP_FIELDS, 'step')
        publish(step['post'])
        # The producer doorbell advances after publishing the slot.
        if next_slot == 0:
            wraps += 1
        peak = max(peak, len(pending))

        consumer = step['consumer']
        if type(consumer) is not int or not 0 <= consumer < ring_size:
            raise ValueError('consumer must be an in-range integer slot')
        release_count = (consumer - pending[0][0]) % ring_size
        if release_count > len(pending):
            raise ValueError('consumer skips beyond the live FIFO')

        unmaps, frees, cleared = step['unmaps'], step['frees'], step['cleared']
        if any(
            type(items) is not list or len(items) != release_count
            for items in (unmaps, frees, cleared)
        ):
            raise ValueError('release lists must have the consumed prefix length')
        for unmap, free, clear in zip(unmaps, frees, cleared):
            head_slot, skb, dma, length = pending[0]
            if (
                type(unmap) is not list or len(unmap) != 2
                or type(unmap[0]) is not int or type(unmap[1]) is not int
                or unmap[0] != dma or unmap[1] != length
                or type(free) is not int or free != skb
                or type(clear) is not int or clear != head_slot
            ):
                raise ValueError('release lists do not match the FIFO prefix')
            pending.popleft()
        retired += release_count

        tail, queued = step['tail'], step['queued']
        if type(tail) is not int or tail != consumer:
            raise ValueError('tail must match consumer')
        if type(queued) is not int or queued != len(pending):
            raise ValueError('queued must match remaining occupancy')

    # Check the numeric half-open intervals for all posts, even retired ones.
    dma_ranges.sort()
    previous_end = 0
    for start, end in dma_ranges:
        if start < previous_end:
            raise ValueError('DMA byte ranges overlap across posts')
        previous_end = end

    return {
        'initial': initial_count,
        'published': len(steps),
        'retired': retired,
        'retained': len(pending),
        'wraps': wraps,
        'peak': peak,
        'physical_completion': False,
    }

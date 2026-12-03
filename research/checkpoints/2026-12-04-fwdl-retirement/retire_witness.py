def _check_fields(record, fields):
    if (
        type(record) is not dict
        or len(record) != len(fields)
        or any(type(key) is not str or key not in fields for key in record)
    ):
        raise ValueError('invalid record fields')


def _matches(observed, expected):
    # Ordinary equality would let booleans match integer fields.
    if type(observed) is not type(expected):
        return False
    if type(expected) is list:
        return len(observed) == len(expected) and all(
            _matches(a, b) for a, b in zip(observed, expected)
        )
    return observed == expected


def verify(posted, epochs, *, ring_size):
    """Validate FIFO release observations without inferring physical completion."""
    if type(ring_size) is not int or ring_size < 3:
        raise ValueError('ring_size must be an integer >= 3')
    if type(posted) is not list or not 0 < len(posted) <= ring_size - 2:
        raise ValueError('invalid posted batch size')
    if type(epochs) is not list or not epochs:
        raise ValueError('epochs must be a nonempty list')

    posted_fields = ('slot', 'skb', 'dma', 'length', 'sha256')
    skb_ids = []
    seen = set()
    ranges = []
    for index, row in enumerate(posted):
        _check_fields(row, posted_fields)
        slot, skb, dma, length, digest = (row[key] for key in posted_fields)
        if type(slot) is not int or not 0 <= slot < ring_size:
            raise ValueError('invalid posted slot')
        if index == 0:
            start = slot
        elif slot != (start + index) % ring_size:
            raise ValueError('posted slots are not consecutive')
        if any(type(value) is not int or value <= 0 for value in (skb, dma, length)):
            raise ValueError('invalid skb, dma, or length')
        if type(digest) is not str or len(digest) != 64 or any(
            char not in '0123456789abcdef' for char in digest
        ):
            raise ValueError('invalid sha256')
        if skb in seen:
            raise ValueError('duplicate skb')
        seen.add(skb)
        skb_ids.append(skb)
        ranges.append((dma, dma + length))

    previous_end = 0
    for dma, end in sorted(ranges):
        if dma < previous_end:
            raise ValueError('overlapping byte ranges')
        previous_end = end

    epoch_fields = (
        'consumer', 'tail_before', 'tail_after', 'queued_before', 'queued_after',
        'unmaps', 'frees', 'cleared', 'pending',
    )
    total = len(posted)
    retired = 0
    for epoch in epochs:
        _check_fields(epoch, epoch_fields)
        consumer = epoch['consumer']
        if type(consumer) is not int or not 0 <= consumer < ring_size:
            raise ValueError('invalid consumer slot')
        tail = (start + retired) % ring_size
        remaining = total - retired
        # Each prefix has a distinct endpoint because remaining < ring_size.
        advance = (consumer - tail) % ring_size
        if advance > remaining:
            raise ValueError('consumer does not delimit an outstanding FIFO prefix')
        stop = retired + advance
        prefix = posted[retired:stop]
        expected = {
            'tail_before': tail,
            'tail_after': consumer,
            'queued_before': remaining,
            'queued_after': total - stop,
            'unmaps': [[row['dma'], row['length']] for row in prefix],
            'frees': skb_ids[retired:stop],
            'cleared': [row['slot'] for row in prefix],
            'pending': skb_ids[stop:],
        }
        for field, value in expected.items():
            if not _matches(epoch[field], value):
                raise ValueError(f'epoch {field} does not match')
        retired = stop

    return {
        'posted': total,
        'retired': retired,
        'retained': total - retired,
        'epochs': len(epochs),
        'physical_completion': False,
    }

from hashlib import sha256

_LIMIT = 1 << 32
_LAST_SEC0 = 1 << 30
_UINT_FIELDS = ('slot', 'producer', 'dma', 'ctrl', 'hw_ring', 'skb')
_READBACKS = ('cpu_data', 'device_data')
_FIELDS = frozenset(_UINT_FIELDS + _READBACKS)


def _uint(value):
    return type(value) is int and value >= 0


def audit_scatter(payload, observations, *, first_slot, ring_size, target, max_chunk=4096):
    '''Audit recorded submissions, not device completion. Raise ValueError on mismatch.'''
    if not isinstance(payload, (bytes, memoryview)):
        raise ValueError('payload must be bytes or a memoryview')
    if not all(map(_uint, (first_slot, ring_size, target, max_chunk))):
        raise ValueError('configuration values must be unsigned integers')
    if first_slot >= ring_size or not 1 <= max_chunk <= 0x3fff:
        raise ValueError('invalid first slot, ring size, or chunk size')

    view = memoryview(payload)
    size = view.nbytes
    if target >= _LIMIT or target + size > _LIMIT:
        raise ValueError('target range exceeds 32 bits')
    source = payload if type(payload) is bytes else view.tobytes()
    count = (size + max_chunk - 1) // max_chunk
    if count >= ring_size:
        raise ValueError('outstanding chunks would exhaust the unconsumed ring')
    chunks, seen_skb = [], set()
    try:
        stream = iter(observations)
    except TypeError as exc:
        raise ValueError('observations must be iterable') from exc

    for i, obs in enumerate(stream):
        if i >= count:
            raise ValueError('extra observation')
        if not isinstance(obs, dict) or dict.keys(obs) != _FIELDS:
            raise ValueError('invalid observation fields')
        slot, producer, dma, ctrl, hw_ring, skb = (
            dict.__getitem__(obs, key) for key in _UINT_FIELDS
        )
        if not all(map(_uint, (slot, producer, dma, ctrl, hw_ring, skb))):
            raise ValueError('observation indices, addresses, and control must be unsigned integers')
        if slot != (first_slot + i) % ring_size or producer != (slot + 1) % ring_size:
            raise ValueError('invalid slot or producer progression')
        if hw_ring != 16:
            raise ValueError('invalid hardware ring')

        offset = i * max_chunk
        length = min(max_chunk, size - offset)
        if not 0 < dma <= _LIMIT - length:
            raise ValueError('invalid DMA range')
        if skb == 0 or skb in seen_skb:
            raise ValueError('zero or duplicate skb identifier')
        if ctrl != (_LAST_SEC0 | (length << 16)):
            raise ValueError('invalid descriptor control word')
        part = source[offset:offset + length]
        for key in _READBACKS:
            data = dict.__getitem__(obs, key)
            if not isinstance(data, bytes) or not bytes.__eq__(data, part):
                raise ValueError(f'{key} must be bytes matching the source slice')
        seen_skb.add(skb)
        chunks.append(dict(slot=slot, producer=producer, dma=dma, length=length))

    if len(chunks) != count:
        raise ValueError('missing observations')
    end = 0
    for chunk in sorted(chunks, key=lambda c: c['dma']):
        if chunk['dma'] < end:
            raise ValueError('overlapping DMA ranges')
        end = chunk['dma'] + chunk['length']
    if isinstance(payload, memoryview) and view.tobytes() != source:
        raise ValueError('source changed during audit')

    for i, chunk in enumerate(chunks):
        offset = i * max_chunk
        chunk['sha256'] = sha256(source[offset:offset + chunk['length']]).hexdigest()
    return dict(bytes=size, sha256=sha256(source).hexdigest(), target=target,
                chunks=chunks, physical_completion=False)

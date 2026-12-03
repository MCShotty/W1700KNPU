'''Validate synthetic WM patch semaphore traces, not hardware observations.'''

_FILE = {'kind': 'file', 'name': 'mediatek/mt7996/mt7996_rom_patch.bin'}
_PROFILES = {
    'accepted': ((2,), _FILE),
    'stale-then-accepted': ((-11, 2), _FILE),
    'short-then-accepted': ((2,), _FILE),
    'denied': ((0,), {'kind': 'load-error', 'rc': -11}),
    'already-loaded': ((1,), {'kind': 'patch-skip'}),
}


def validate(events, *, profile) -> dict:
    '''Validate an ordered iterable of event dicts or raise ValueError.

    Fields must match the stage schema exactly, with no scalar coercion.
    RX metadata uses a nonnegative length, integer sequence and unsigned
    status byte. Short frames are discarded by the common RX dispatcher;
    they never test the parser's own, shorter minimum.
    '''
    if type(profile) is not str or profile not in _PROFILES:
        raise ValueError('unknown profile')
    try:
        trace = iter(events)
    except TypeError as exc:
        raise ValueError('events must be an iterable of event dicts') from exc
    end = object()

    def take(kind, **fields):
        event = next(trace, end)
        if event is end:
            raise ValueError(f'missing {kind} event')
        fields = {'kind': kind, **fields}
        if (type(event) is not dict or any(type(key) is not str for key in event)
                or event.keys() != fields.keys()):
            raise ValueError(f'invalid fields for {kind} event')
        for key, want in fields.items():
            value = event[key]
            if want is int:
                valid = type(value) is int
            else:
                valid = type(value) is type(want) and value == want
            if not valid:
                raise ValueError(f'invalid {kind}.{key}')
        return event

    expected_results, terminal = _PROFILES[profile]
    take('request', seq=1, cid=16, op=1)
    if profile == 'short-then-accepted':
        for length in (40, 41, 43):
            take('rx', origin='modeled', len=length, seq=1, status=None if length==40 else 2)
            take('drop', stage='mt7996_queue_rx_skb')
    results = []
    for expected in expected_results:
        rx = take('rx', origin='modeled', len=int, seq=int, status=int)
        length = rx['len']
        if length != 44 or not 1 <= rx['seq'] <= 15 or not 0 <= rx['status'] <= 255:
            raise ValueError('invalid RX length or status byte')

        if rx['seq'] != 1:
            result = -11
        else:
            result = rx['status']  # Byte at offset 40.
        take('parse', result=result)
        if result != expected:
            raise ValueError(f'RX does not match profile {profile!r}')
        results.append(result)

    last = take(**terminal)
    if next(trace, end) is not end:
        raise ValueError('unexpected event after terminal stage')
    return {
        'profile': profile,
        'parser_results': results,
        'requested_file': last.get('name'),
        'physical_mcu_reply': False,
        'download_observed': False,
    }

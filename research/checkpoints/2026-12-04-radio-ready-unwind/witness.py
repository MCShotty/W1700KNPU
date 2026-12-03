"""Independent, bounded verification of the compiled delay-loop observation."""
def verify_poll(events, *, mask, target, timeout_ms, tick_ms):
    def integer(value, low, high):
        return type(value) is int and low <= value <= high

    if not (integer(mask, 0, 0xffffffff) and integer(target, 0, 0xffffffff) and target & ~mask == 0
            and integer(timeout_ms, 0, 0x7fffffff) and integer(tick_ms, 1, 0x7fffffff // 2000)):
        raise ValueError('invalid poll contract')
    budget = timeout_ms // tick_ms + 1
    if budget > 4096 or type(events) not in (list, tuple) or not 2 <= len(events) <= 2 * budget + 1:
        raise ValueError('invalid event count or budget')
    pos = 0

    def take(name):
        nonlocal pos
        if pos >= len(events):
            raise ValueError('missing ' + name)
        pair = events[pos]
        pos += 1
        if type(pair) not in (list, tuple) or len(pair) != 2 or pair[0] != name:
            raise ValueError('expected ' + name)
        return pair[1]

    sleeps = 0
    for reads in range(1, budget + 1):
        value = take('read')
        if not integer(value, 0, 0xffffffff) or value & ~mask:
            raise ValueError('invalid masked sample')
        success = value == target
        if success:
            break
        delay = take('sleep')
        if type(delay) not in (list, tuple) or not all(type(v) is int for v in delay) or tuple(delay) != (
                1000 * tick_ms, 2000 * tick_ms, 2):
            raise ValueError('wrong delay')
        sleeps += 1
    result = take('poll_return')
    if not integer(result, 0, 1) or result != int(success) or pos != len(events):
        raise ValueError('return does not follow the observed samples')
    return dict(reads=reads, sleeps=sleeps, success=success)

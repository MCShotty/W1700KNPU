"""Compare ordered stock transport observations without treating a match as device acceptance."""
_FIELDS = ('command', 'wait', 'byte_count', 'payload_sha256')
_HEX = frozenset('0123456789abcdef')


def _count(records):
    if type(records) is not list or not 1 <= len(records) <= 8192:
        raise ValueError('expected a list of 1..8192 records')
    return len(records)


def _record(row):
    if type(row) not in (list, tuple) or len(row) != 4:
        raise ValueError('expected a four-field list or tuple')
    command, wait, byte_count, digest = row
    if (type(command) is not int or not 0 <= command <= 0xffffffff or type(wait) is not bool
            or type(byte_count) is not int or not 0 <= byte_count <= 8192
            or type(digest) is not str or len(digest) != 64 or not _HEX.issuperset(digest)):
        raise ValueError('invalid transmit record')
    return command, wait, byte_count, digest


def compare(left, right):
    left_count, right_count = _count(left), _count(right)
    first = None
    for index in range(max(left_count, right_count)):
        a = _record(left[index]) if index < left_count else None
        b = _record(right[index]) if index < right_count else None
        if first is not None:  # Validate the tail even after a difference.
            continue
        if a is None:
            field = 'missing_left'
        elif b is None:
            field = 'missing_right'
        else:
            field = next((name for name, x, y in zip(_FIELDS, a, b) if x != y), None)
        if field is not None:
            first = {'index': index, 'field': field}
    return dict(equal=first is None, left_count=left_count, right_count=right_count,
                matched_prefix=left_count if first is None else first['index'], first_difference=first)

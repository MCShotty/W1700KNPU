"""Independent checks for the outer effect traces of three RV32 leaves."""

_U32_MAX = 0xFFFFFFFF


def _require_u32(value, field):
    if type(value) is not int or not 0 <= value <= _U32_MAX:
        raise ValueError(f"{field} must be an unsigned 32-bit integer")


class _Trace:
    def __init__(self, name, events):
        if not isinstance(events, (list, tuple)):
            raise ValueError(f"{name}: events must be an array")
        self.name = name
        self.events = events
        self.index = 0
        self.counts = {"r": 0, "w": 0, "call": 0}

    def _fail(self, message):
        raise ValueError(f"{self.name}: event {self.index}: {message}")

    def _record(self, kind, size):
        if self.index == len(self.events):
            self._fail(f"missing {kind!r} event")
        record = self.events[self.index]
        if (not isinstance(record, (list, tuple)) or len(record) != size
                or type(record[0]) is not str or record[0] != kind):
            self._fail(f"expected a {kind!r} event with {size} fields")
        return record

    def _advance(self, kind):
        self.counts[kind] += 1
        self.index += 1

    def call(self, target, *args):
        _, actual_target, actual_args = self._record("call", 3)
        if (type(actual_target) is not int or actual_target != target
                or not isinstance(actual_args, (list, tuple))
                or len(actual_args) != len(args)
                or any(type(a) is not int or a != b
                       for a, b in zip(actual_args, args))):
            self._fail(f"expected call {target:#010x} with arguments "
                       f"[{', '.join(map(hex, args))}]")
        self._advance("call")

    def _memory(self, kind, address, width, expected=None):
        _, actual_address, actual_width, value = self._record(kind, 4)
        if (type(actual_address) is not int or actual_address != address
                or type(actual_width) is not int or actual_width != width):
            self._fail(f"expected {width}-byte {kind!r} at {address:#010x}")
        if type(value) is not int or not 0 <= value < (1 << (8 * width)):
            self._fail(f"value at {address:#010x} must be unsigned and fit in {width} byte(s)")
        if expected is not None and value != expected:
            self._fail(f"write at {address:#010x}: expected {expected:#x}, got {value:#x}")
        self._advance(kind)
        return value

    def read(self, address, width):
        return self._memory("r", address, width)

    def write(self, address, width, value):
        self._memory("w", address, width, value)

    def finish(self, returned, expected):
        if self.index != len(self.events):
            self._fail("extra event(s)")
        if returned != expected:
            raise ValueError(f"{self.name}: returned {returned:#010x}, expected {expected:#010x}")
        return {"events": self.index, "reads": self.counts["r"],
                "writes": self.counts["w"], "calls": self.counts["call"]}


def _l2(t):
    # s3: AUIPC is relative to each instruction, not the routine entry.
    t.call(0x840048F4, 0x8401C744, 0x8401BF3C)
    t.write(0x1EC0F200, 4, 1)
    t.call(0x840103AA, 0x3E880000, 0, 0x40000)  # tail call


# s4: (first address, entry stride, store width in bytes, value),
# in instruction order within each entry, not grouped by address.
_TABLE_STORES = (
    (0x3E90461C, 1, 1, 0),
    (0x3E9045E8, 1, 1, 0),
    (0x3E9029F8, 8, 4, 0),
    (0x3E9029FC, 8, 4, 0),
    (0x3E901F50, 8, 4, 0),
    (0x3E901F54, 8, 4, 0),
    (0x3E9045A4, 4, 4, 0),
    (0x3E903910, 4, 4, 0),
    (0x3E902CD0, 1, 1, 0xFF),
    (0x3E9045FC, 1, 1, 0xFF),
)


def _tables(t, lookup):
    t.write(0x3E90396B, 1, 0)
    t.write(0x3E901FD8, 1, 0)
    t.write(0x3E9045E4, 1, 0)
    t.write(0x3E9021F0, 2, 3)
    t.write(0x3E90396B, 1, 1)
    for entry in range(16):
        for base, stride, width, value in _TABLE_STORES:
            t.write(base + entry * stride, width, value)
    t.call(0x8400B928)
    t.call(0x8400A364, 2)
    t.write(0x3E904588, 4, 0)
    t.write(0x3E9021E0, 4, 0x1A)
    t.write(0x3E9021E4, 4, 0)
    t.write(0x3E902A84, 4, 0)
    t.call(0x8400BAAE)
    t.call(0x84005200, 0x109)
    t.write(0x3E902AC0, 4, lookup)  # s4: this leaves a0 unchanged


def _aux(t, lookup):
    t.call(0x84005200, 0x181)
    descriptor_word = 0x7F4087FF
    t.write(0x1FB50800, 4, lookup & 0x1FFFFFFF)
    t.write(0x1FB50804, 4, 0x800)
    t.write(0x3E901F34, 4, descriptor_word)
    t.write(0x3E901F1C, 4, lookup)
    for offset in range(0, 0x10000, 0x20):
        flags = (lookup + offset + 7) & _U32_MAX
        word = (lookup + offset + 0x14) & _U32_MAX
        # s5: lbu precedes the word store, then sb uses that particular byte.
        old = t.read(flags, 1)
        t.write(word, 4, descriptor_word)
        t.write(flags, 1, (old & 0x3F) | 0x80)
    t.write(0x1FB50808, 4, 0)
    t.write(0x3E9046C8, 4, 0x7FF)
    t.write(0x1FB50A2C, 4, 0x01010101)
    t.write(0x1FB50A28, 4, 1)
    control = 0x1FB50A04
    for bits in (0x01, 0x40, 0x30):
        old = t.read(control, 4)  # Each native lw supplies a fresh value.
        t.write(control, 4, old | bits)
    t.call(0x84003254, 0x5F, 0x84008F6E, 1)
    t.write(0x1FB52230, 4, 3)
    t.write(0x1FB521F0, 4, 0x80048004)
    control = 0x1FB50FE8
    old = t.read(control, 4)
    t.write(control, 4, (old & 0xFFF300FF) | 0x00190100)


def check(name, events, returned, *, lookup=0, clear_return=0):
    """Check one call's non-stack effects and observed a0.

    Return a dict of counts: `events`, `reads`, `writes`, and `calls`.
    Memory records are ["r" or "w", address, width_in_bytes, value]. Helper
    records are ["call", target, [meaningful uint32 arguments]]. The trace
    excludes helper bodies. Arrays can be Python lists or tuples.

    `clear_return` is the L2 tail helper's result; `lookup` is the lookup
    helper's result for tables/aux. Only the relevant keyword is used. Any
    mismatch, including a missing or extra record, raises ValueError.
    """
    if type(name) is not str or name not in ("l2", "tables", "aux"):
        raise ValueError("name must be 'l2', 'tables', or 'aux'")
    _require_u32(returned, "returned")
    t = _Trace(name, events)
    if name == "l2":
        _require_u32(clear_return, "clear_return")
        _l2(t)
        expected = clear_return
    else:
        _require_u32(lookup, "lookup")
        if name == "tables":
            _tables(t, lookup)
            expected = lookup
        else:
            _aux(t, lookup)
            expected = 0
    return t.finish(returned, expected)

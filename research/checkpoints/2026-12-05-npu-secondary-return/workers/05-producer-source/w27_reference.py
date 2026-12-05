"""Offline pre-state parser for the W27 bookkeeping body, not a trace source."""

LIMIT = 0x4000
U32_SPACE = 1 << 32
STATS_PTR = 0x3e901f08
GUARD_LO = b"\xa5\x5a"
GUARD_HI = b"\x5a\xa5"


def reference(gp, fields, guarded_table, raw_id, *, resident):
    """Return (pre-native-wrap uint16 cursor, ordered access specification).

    fields maps byte addresses to exact-width little-endian field snapshots.
    guarded_table is (start_address, bytes): lower canary, 0x8000 payload
    bytes, upper canary. The canaries are a fixture convention, not an ABI.
    The caller certifies CPU ownership and room and supplies resident slot
    -> ID metadata, including held-back slots. Payload bytes don't establish
    residency. Each expected access is ("R" or "W", address, width, value).
    """
    token = raw_id & 0xffff
    if not 0 <= gp < U32_SPACE or not 0 <= raw_id < U32_SPACE or token >= LIMIT:
        raise ValueError("not an RV32 gp and valid raw ID")

    spec = []

    def read(addr, width):
        data = fields.get(addr)
        if (not 0 <= addr <= U32_SPACE - width or addr % width
                or data is None or len(data) != width):
            raise ValueError(f"expected aligned {width}-byte field at {addr:#x}")
        value = int.from_bytes(data, "little")
        spec.append(("R", addr, width, value))
        return value

    table = read(gp + 0x7e0, 4)
    cursor = read(gp + 0x7d8, 2)
    total_addr = gp + 0x7e4
    total = read(total_addr, 4)
    stats = read(STATS_PTR, 4)

    base, region = guarded_table
    end = base + len(region)
    if (not 0 <= base < end <= U32_SPACE or table != base + 2 or table % 2
            or len(region) != 2 * LIMIT + 4
            or region[:2] != GUARD_LO or region[-2:] != GUARD_HI):
        raise ValueError("invalid guarded table span or canary")
    if cursor >= LIMIT:
        raise ValueError("cursor outside guarded table payload")
    if cursor in resident or token in resident.values():
        raise ValueError("occupied producer slot or duplicate resident ID")

    spec.append(("W", table + 2 * cursor, 2, token))
    spec.append(("W", total_addr, 4, (total + 1) & 0xffffffff))
    if stats:
        addr = stats + 0x18
        count = read(addr, 4)
        spec.append(("W", addr, 4, (count + 1) & 0xffffffff))

    # Require distinct fixture regions, including the two table canaries.
    spans = sorted([(base, end)] + [(a, a + w) for op, a, w, _ in spec if op == "R"])
    if any(left[1] > right[0] for left, right in zip(spans, spans[1:])):
        raise ValueError("overlapping fixture spans")
    return (cursor + 1) & 0xffff, tuple(spec)

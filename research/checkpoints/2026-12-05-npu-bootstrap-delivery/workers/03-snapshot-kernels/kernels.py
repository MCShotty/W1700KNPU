"""Value reference for typed reads from one validated local CPU snapshot."""

SNAPSHOT_SIZE = 12
PAYLOAD_OFFSET = 8

Snapshot = bytes | bytearray | memoryview


def _octets(snapshot: Snapshot) -> memoryview:
    view = memoryview(snapshot)
    if (
        view.ndim != 1
        or view.itemsize != 1
        or not view.c_contiguous
        or view.nbytes != SNAPSHOT_SIZE
    ):
        raise ValueError("expected one contiguous 12-byte local snapshot")
    # Interpret signed and unsigned byte buffers alike, without copying or
    # retaining writable access through this view.
    return view.cast("B").toreadonly()


def read_byte(snapshot: Snapshot) -> int:
    """Return the zero-extended octet at offset 8 (0 through 255)."""
    return _octets(snapshot)[PAYLOAD_OFFSET]


def read_word(snapshot: Snapshot) -> int:
    """Return the unsigned 32-bit value of offsets 8 through 11, little-endian."""
    view = _octets(snapshot)
    return int.from_bytes(view[PAYLOAD_OFFSET : PAYLOAD_OFFSET + 4], "little", signed=False)

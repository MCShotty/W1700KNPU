"""Fixed byte-level pins for s4 OWNER.json and s3 OWNER_STAGE.json.

s3:158 records the s4 file digest. No literal s3 file digest is published in
s1–s7. Derive its pin from a complete, input-independent specimen of s3 and
s5:87's exact serialization. Do not canonicalize bytes received from disk.
"""
import json
from hashlib import sha256

REPLIES = 339
OWNER_SHA256 = "e9f052440a62fdb030be2520a83463abaa47b2a73ec529bcdd6cfb5c16ef9889"
WIRE_SHA256 = "fef062c77a8b40dfd78c51b2546fe6103c6c7feaadf7caf65c9a5634948558f5"
SOURCE_LOCK = "fcc181b2e143dc356b20aa516f3241e7c1846b90bb40655e498711649dd4d105"

# s3:115–156 and s5:16–21. These are (firmware address, byte width).
LAYOUT = {
    "admission": (0x3e906104, 4), "budget": (0x3e9021f0, 2),
    "consumer": (0x3e902a7a, 2), "feature": (0x3e90472c, 1),
    "fifo": (0x3e904594, 4), "mode": (0x3e9046f8, 1),
    "producer": (0x3e902ac4, 2), "service": (0x3e9046f0, 4),
    "start": (0x3e904708, 4), "stats": (0x3e901f18, 4),
}
STAGE_OFFSETS = (0x88, *range(0x98, 0xc4, 4))
FIFO_BASE, STATS_BASE = 0x3e8a9670, 0x3e8614e0
FIFO_SLOTS, SLOT_BYTES = 128, 12
FIFO_SHA256 = "983bbe372796762c6c9e0b4223cbbe74bad65edf1b894cf63a8efdeb74f42228"


def stage_specimen():
    """Return the complete expected s3 document, with no receipt as input."""
    points = {1: (0, 0), 301: (1, 1), 312: (2, 2), 314: (2, 2),
              337: (2, 2), 338: (2, 3), 339: (3, 3)}

    def sample(phase):
        cells = dict.fromkeys(LAYOUT, 0)
        fifo = counters = None
        if phase >= 1:
            cells['budget'] = 3
        if phase >= 2:
            cells.update(fifo=FIFO_BASE, stats=STATS_BASE)
            endpoint = (b'\xff' * 4 + bytes(8)).hex()
            fifo = dict(first=endpoint, last=endpoint, owned=0, sha256=FIFO_SHA256)
            counters = {hex(off): 0 for off in STAGE_OFFSETS}
        if phase == 3:
            cells.update(mode=3, service=1)
        return dict(cells=cells, fifo=fifo, counters=counters)

    return dict(
        admission=0,
        changes=[dict(before_serial=10, observed=sample(1)),
                 dict(serial=305, observed=sample(2)),
                 dict(serial=338, observed=sample(3))],
        drain=[0] * 13, experimental=False, hardware=False,
        layout={k: list(v) for k, v in LAYOUT.items()},
        matched_replies=REPLIES, owner_sha256=OWNER_SHA256, parked=[1] * 8,
        points={str(n): dict(before=sample(b), after=sample(a))
                for n, (b, a) in points.items()},
        source_lock=SOURCE_LOCK, terminal=sample(3), wire_sha256=WIRE_SHA256,
    )


STAGE_SHA256 = sha256((json.dumps(stage_specimen(), indent=2, sort_keys=True)
                       + '\n').encode('utf-8')).hexdigest()

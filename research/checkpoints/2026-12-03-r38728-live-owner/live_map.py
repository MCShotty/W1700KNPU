"""Validate the profile-0 host allocation roster against live firmware table readbacks."""
from collections import Counter
from dataclasses import dataclass
import hashlib
import struct


def need(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class Extent:
    slot: int
    words: tuple

    @property
    def size(self):
        return self.words[2]

    @property
    def cpu(self):
        return self.words[3] | self.words[4] << 32

    @property
    def dma(self):
        return self.words[5] | self.words[6] << 32

    @property
    def alias(self):
        return (self.dma & 0x3fffffff) | 0x40000000


def disjoint(spans):
    spans = sorted(spans)
    return all(n > 0 for _, n in spans) and all(a + n <= b for (a, n), (b, _) in zip(spans, spans[1:]))


def expected(frames):
    extents, pubs, ops = {}, {}, []
    for serial, op, arg, wire, _, data in frames:
        w = struct.unpack('<64I', wire)
        need(serial == len(ops) + 22 and w[5:7] == (serial, op), 'Uncorrelated supplier')
        ops.append(op)
        if op == 2:
            key = w[19:21]
            need(arg == w[18] == len(extents) and key not in extents and w[25] == 0, 'Duplicate/misordered enrollment')
            extents[key] = Extent(arg, w[19:26])
        if op == 3:
            need(arg == len(pubs) == w[18] and arg < 129, 'Misordered publication')
            key = (1, arg) if arg < 128 else (5, 0)
            e = extents[key]
            need(e.size == len(data) == (65536 if arg < 128 else 8192) and
                 w[19:24] == (arg + 1, int(arg == 128), key[1], e.dma, 0), 'Incorrect publication command')
            pubs[arg] = (e, sha(data))
    need(len(ops) == 270 and ops[0] == 1 and ops[-1] == 4 and
         Counter(ops) == {1: 1, 2: 139, 3: 129, 4: 1}, 'Incomplete caller')
    need(Counter(k[0] for k in extents) == {0: 2, 1: 128, 2: 8, 5: 1}, 'Wrong profile')
    for field in ('cpu', 'dma', 'alias'):
        need(disjoint((getattr(e, field), e.size) for e in extents.values()), 'Overlapping ' + field)
    return extents, pubs


def check_publications(pubs, pointers, read):
    need(len(pointers) == len(pubs) == 129, 'Incomplete live pointer table')
    data = []
    for i, ptr in enumerate(pointers):
        extent, digest = pubs[i]
        need(ptr == extent.alias, f'Published address differs at slot {i}')
        actual = read(ptr, extent.size)
        need(len(actual) == extent.size and sha(actual) == digest, f'Published contents differ at slot {i}')
        data.append(struct.pack('<5I', i, extent.slot, extent.dma, ptr, extent.size) + bytes.fromhex(digest))
    return sha(b''.join(data))


def inspect(layout, regions, host_journal, firmware_journal, allocation, pointers, read):
    extents, pubs = layout
    need(len(host_journal) == len(firmware_journal) == 30356 and host_journal[60:] == firmware_journal[60:],
         'Owner roster differs')
    need(set(regions) == set(extents), 'Missing or unexpected coherent allocation')
    for key, e in extents.items():
        need(regions[key] == (e.alias, e.size) and allocation(e.slot) == (e.cpu, e.dma, e.size),
             'Host allocation readback differs at slot ' + str(e.slot))
        need(struct.unpack_from('<7I', firmware_journal, 276 + 28 * e.slot) == e.words,
             'Firmware extent differs at slot ' + str(e.slot))
        mask, = struct.unpack_from('<I', firmware_journal, 276 + 139 * 28 + 4 * e.slot)
        need(mask == (15 if key[0] in (1, 5) else 9), 'Wrong exposure at slot ' + str(e.slot))
    return dict(extents=len(extents), publications=len(pubs), published_bytes=sum(e.size for e, _ in pubs.values()),
                content_kinds=len({v[1] for v in pubs.values()}), map_sha256=check_publications(pubs,pointers,read),
                owner_roster_sha256=sha(firmware_journal[60:]))

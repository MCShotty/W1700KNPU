"""Expected mt76 queue-register transactions for the selected four-ring profile."""


def expected_writes(kind, qid, n, dma):
    if kind not in ('tx', 'rx') or type(qid) is not int or qid not in (0, 1):
        raise ValueError('Invalid ring')
    if type(n) is not int or n != (1024 if kind == 'tx' and qid == 0 else 512):
        raise ValueError('Invalid ring size')
    if type(dma) is not int or not 0 < dma < 1 << 32 or dma % 4:
        raise ValueError('Invalid descriptor DMA address')
    base = (0x30d0a0 if kind == 'tx' else 0x30d180) + 16 * qid
    return [('regmap_write', base+8, 0), ('regmap_write', base+12, 0),
            ('regmap_write', base+4, n), ('regmap_write', base, dma),
            ('regmap_read', base+12, 0)]

from hashlib import sha256
from struct import Struct


_TRAILER_SIZE = 36
_REGION_SIZE = 40
_REGION_FIELDS = Struct('<IIB')
_CHUNK_SIZE = 4096


def inspect_image(blob: bytes) -> dict:
    """Return image metadata, or raise ValueError for an invalid layout."""
    if type(blob) is not bytes:
        raise ValueError('expected an immutable byte image')
    trailer_start = len(blob) - _TRAILER_SIZE
    if trailer_start < 0:
        raise ValueError('image is shorter than the trailer')

    region_count = blob[trailer_start + 2]
    if region_count == 0:
        raise ValueError('region count must be positive')

    table_start = trailer_start - region_count * _REGION_SIZE
    if table_start < 0:
        raise ValueError('region table extends before the start of the image')

    records = []
    payload_bytes = 0
    for index in range(region_count):
        record_start = table_start + index * _REGION_SIZE
        target, length, feature = _REGION_FIELDS.unpack_from(
            blob, record_start + 16
        )
        if length == 0:
            raise ValueError(f'region {index} has zero payload length')
        end = payload_bytes + length
        if end > table_start:
            raise ValueError(f'region {index} payload overlaps the region table')
        records.append((payload_bytes, target, length, feature))
        payload_bytes = end

    view = memoryview(blob)
    regions = []
    for index, (offset, target, length, feature) in enumerate(records):
        data = view[offset : offset + length]
        chunks = []
        for start in range(0, length, _CHUNK_SIZE):
            chunk = data[start : start + _CHUNK_SIZE]
            chunks.append([len(chunk), sha256(chunk).hexdigest()])
        regions.append({
            'index': index,
            'offset': offset,
            'target': target,
            'length': length,
            'feature': feature,
            'sha256': sha256(data).hexdigest(),
            'chunks': chunks,
        })

    return {
        'file_sha256': sha256(blob).hexdigest(),
        'region_count': region_count,
        'payload_bytes': payload_bytes,
        'gap_bytes': table_start - payload_bytes,
        'regions': regions,
    }

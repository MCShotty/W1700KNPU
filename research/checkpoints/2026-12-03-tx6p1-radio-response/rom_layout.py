"""Inspect packed ROM patch metadata without extracting firmware."""

from hashlib import sha256
from struct import Struct

# Read the header u32s at offsets 20, 24, and 44; skip the other fields.
_HEADER = Struct(">20xII16xI48x")
_SECTION = Struct(">7I36x")


def inspect_patch(blob: bytes) -> dict:
    """Return metadata and SHA-256 digests, or raise ValueError on bad layout."""
    data = memoryview(blob)
    total = len(data)
    if total < _HEADER.size:
        raise ValueError("truncated patch header")

    hw_sw_ver, patch_ver, n_region = _HEADER.unpack_from(data)
    table_end = _HEADER.size + n_region * _SECTION.size
    if table_end > total:
        raise ValueError("truncated section table")

    regions = []
    for index in range(n_region):
        record_offset = _HEADER.size + index * _SECTION.size
        (
            section_type,
            offset,
            declared_size,
            target,
            length,
            key_info,
            align_len,
        ) = _SECTION.unpack_from(data, record_offset)
        if offset > total or length > total - offset:
            raise ValueError(f"region {index} is out of bounds")
        if (section_type & 0xFFFF) != 2:
            raise ValueError(f"region {index} has an unsupported type")

        regions.append({
            "index": index,
            "type": section_type,
            "offset": offset,
            "declared_size": declared_size,
            "target": target,
            "length": length,
            "key_info": key_info,
            "align_len": align_len,
            "sha256": sha256(data[offset:offset + length]).hexdigest(),
        })

    return {
        "bytes": total,
        "sha256": sha256(data).hexdigest(),
        "hw_sw_ver": hw_sw_ver,
        "patch_ver": patch_ver,
        "n_region": n_region,
        "regions": regions,
    }

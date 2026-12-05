"""Content and order SHA-256s of (relative byte offset, uint16 value) rows.

The public receipts specify the commitments but not the legacy ordered-stream
serialization. A format match is reported only if it reproduces *all three*
anchored W26 commitments. Independently of that result, use an explicit
address-free stream encoding for the reconstructed order comparison.
"""
import hashlib
from itertools import permutations, product
import struct


def contents(rows):
    data = bytearray(2 * len(rows))
    for off, value in rows:
        struct.pack_into("<H", data, off, value)
    return hashlib.sha256(data).hexdigest()


def ordered(rows):
    h = hashlib.sha256()
    for off, value in rows:
        h.update(struct.pack("<IBH", off, 2, value))
    return h.hexdigest()


def _binary_hashes(rows):
    off, val = zip(*rows)
    for unit, position in (("byte_offset", off), ("halfword_index", tuple(x // 2 for x in off))):
        for endian in ("little", "big"):
            fields = {"offset": position, "value": val, "width": (2,) * len(off)}
            # Precompute byte columns, then interleave in C via stride slices.
            col = {(k, s): bytes((v >> (8 * s)) & 255 for v in vs)
                   for k, vs in fields.items() for s in range(2 if k != "width" else 1)}
            zero = bytes(len(rows))
            for keys in (("offset", "value"), ("value", "offset"), *permutations(fields)):
                for widths in product(*((1, 2, 4, 8) if k == "width" else (2, 4, 8) for k in keys)):
                    stride = sum(widths)
                    data = bytearray(stride * len(rows))
                    i = 0
                    for k, n in zip(keys, widths):
                        for j in (range(n) if endian == "little" else reversed(range(n))):
                            data[i::stride] = col.get((k, j), zero)
                            i += 1
                    label = (endian, unit, tuple(zip(keys, widths)))
                    yield label, hashlib.sha256(data).hexdigest()


def _text_hashes(rows):
    off, val = zip(*rows)
    for unit, position in (("byte_offset", off), ("halfword_index", tuple(x // 2 for x in off))):
        for notation in ("decimal", "hex", "hex-padded"):
            fmt = {"decimal": "d", "hex": "x", "hex-padded": "08x"}[notation]
            columns = {"offset": [format(x, fmt) for x in position],
                       "value": [format(x, fmt) for x in val], "width": ["2"] * len(off)}
            for keys in (("offset", "value"), ("value", "offset"),
                         *permutations(("offset", "width", "value"))):
                fields = tuple(columns[k] for k in keys)
                if notation == "decimal":
                    for sep in (",", ", "):
                        for left, right in (("[", "]"), ("(", ")")):
                            recs = [left + sep.join(v) + right for v in zip(*fields)]
                            for style, data in (("list", "[" + sep.join(recs) + "]"),
                                                ("lines", "\n".join(recs) + "\n"),
                                                ("concat", "".join(recs))):
                                yield ("text", unit, keys, left, sep, style), hashlib.sha256(data.encode("ascii")).hexdigest()
                for sep in (":", ",", " "):
                    line = [sep.join(v) for v in zip(*fields)]
                    for end in ("\n", ";"):
                        data = end.join(line) + end
                        yield ("text", notation, unit, keys, sep, end), hashlib.sha256(data.encode("ascii")).hexdigest()
        # Common compact JSON object-stream spellings; keys sorted as in s1.
        for p, v in product(("offset", "off", "addr", "index"), ("value", "val")):
            for w in (None, "width", "size"):
                keys = sorted(k for k in (p, v, w) if k is not None)
                template = "{" + ",".join('"' + k + '":%d' for k in keys) + "}"
                cols = {p: position, v: val, w: (2,) * len(off)}
                recs = [template % r for r in zip(*(cols[k] for k in keys))]
                data = "[" + ",".join(recs) + "]"
                yield ("compact_json_objects", unit, p, v, w), hashlib.sha256(data.encode("ascii")).hexdigest()


def match_receipts(tables, commitments):
    """Return (matched format, recomputed W26 SHA dict), or (None, {}).

    Filter on zero first, then independently require small and regular. The
    commitments here are W26's validated observations, never W28 inputs chosen
    to match a serialization. Formats are local candidates, not source claims.
    """
    for hashes in (_binary_hashes, _text_hashes):
        matches = {layout: digest for layout, digest in hashes(tables["zero"])
                   if digest == commitments["zero"]}
        if matches:
            for name in ("small", "regular"):
                matches = {layout: matches[layout] for layout, digest in hashes(tables[name])
                           if layout in matches and digest == commitments[name]}
                if not matches:
                    break
            if matches:
                layout = next(iter(matches))
                # Return outputs of the computations, not copies of the pins.
                return layout, {name: next(digest for fmt, digest in hashes(rows) if fmt == layout)
                                for name, rows in tables.items()}
    return None, {}

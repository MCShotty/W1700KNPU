"""Check the content join for the six nominal W29 requests, offline only."""

import hashlib
import json
from pathlib import Path
import sys

PLAN = ((18, 1), (32, 4), (8, 4), (23, 4), (7, 4), (12, 1))
LENGTH = 12
OFFSET = 8
ROLES = ("parent", "child", "shipping")
MAX_JSON_BYTES = 64 * 1024
ACCEPTED_SCHEMA = "w29-wire-accepted-v1"
RECEIPTS_SCHEMA = "w29-wire-receipts-v1"
REPORT_SCHEMA = "w29-wire-identity-v1"
DELIVERY = "offline-replay"


class EvidenceError(ValueError):
    """Invalid evidence. Diagnostics identify a slot, never its raw contents."""


def _need(ok, where, reason):
    if not ok:
        raise EvidenceError(f"{where}: {reason}")


def _unique_object(pairs):
    obj = {}
    for key, value in pairs:
        _need(key not in obj, "JSON", "duplicate object member")
        obj[key] = value
    return obj


def _small_integer(text):
    _need(len(text) <= 4, "JSON", "integer token too long")
    return int(text)


def _not_an_integer(_):
    raise EvidenceError("JSON: non-integer number")


def _decode(data, where):
    _need(type(data) is bytes and 0 < len(data) <= MAX_JSON_BYTES,
          where, "expected bounded UTF-8 JSON bytes")
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=_unique_object,
                          parse_int=_small_integer, parse_float=_not_an_integer,
                          parse_constant=_not_an_integer)
    except EvidenceError as exc:
        raise EvidenceError(f"{where}: {exc}") from None
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        raise EvidenceError(f"{where}: invalid UTF-8 JSON") from None


def _object(obj, keys, where):
    _need(type(obj) is dict and obj.keys() == set(keys.split()),
          where, "unexpected field set")
    return obj


def _array(items, count, where):
    _need(type(items) is list and len(items) == count,
          where, f"expected exactly {count} ordered entries")
    return items


def _equal_int(value, expected, where):
    _need(type(value) is int and value == expected,
          where, f"expected integer {expected}")


def _hex(value, size, where):
    _need(type(value) is str and len(value) == 2 * size
          and all(c in "0123456789abcdef" for c in value),
          where, f"expected {size} bytes of lowercase hex")
    return value


def _request_slot(row, seq, operation_id, where):
    _equal_int(row["seq"], seq, f"{where}.seq")
    _equal_int(row["operation_id"], operation_id, f"{where}.operation_id")
    _equal_int(row["length"], LENGTH, f"{where}.length")


def _accepted(data):
    manifest = _object(_decode(data, "manifest"), "schema accepted images", "manifest")
    _need(manifest["schema"] == ACCEPTED_SCHEMA, "manifest.schema", "unsupported schema")
    rows = _array(manifest["accepted"], len(PLAN), "manifest.accepted")
    staging = set()
    for seq, ((operation_id, _), row) in enumerate(zip(PLAN, rows), 1):
        where = f"manifest.accepted slot {seq}"
        _object(row, "seq operation_id length host_staging_sha256", where)
        _request_slot(row, seq, operation_id, where)
        digest = _hex(row["host_staging_sha256"], 32, f"{where}.host_staging_sha256")
        _need(digest not in staging, where, "duplicate accepted request digest")
        staging.add(digest)

    pins = manifest["images"]
    _need(type(pins) is list and 1 <= len(pins) <= len(ROLES),
          "manifest.images", "expected a nonempty ordered image set")
    roles, images = set(), set()
    for index, pin in enumerate(pins, 1):
        where = f"manifest.images slot {index}"
        _object(pin, "role image_sha256", where)
        role = pin["role"]
        _need(type(role) is str and role in ROLES, f"{where}.role", "unknown image role")
        digest = _hex(pin["image_sha256"], 32, f"{where}.image_sha256")
        _need(role not in roles and digest not in images, where, "duplicate image role or digest")
        roles.add(role)
        images.add(digest)
    return rows, pins


def _checked_row(row, accepted, image_sha, seq, operation_id, width, where):
    _object(row, "seq operation_id length request_sha256 image_sha256 checked "
                 "guest_snapshot cpu_read", where)
    _request_slot(row, seq, operation_id, where)
    _need(row["image_sha256"] == image_sha, f"{where}.image_sha256", "wrong image")
    _need(row["checked"] is True, f"{where}.checked", "checked receipt required")
    host_sha = accepted["host_staging_sha256"]
    _need(row["request_sha256"] == host_sha, f"{where}.request_sha256",
          "does not match accepted staging digest")

    path = f"{where}.guest_snapshot"
    snap = _object(row["guest_snapshot"], "length sha256 bytes_hex", path)
    _equal_int(snap["length"], LENGTH, f"{path}.length")
    snapshot = bytes.fromhex(_hex(snap["bytes_hex"], LENGTH, f"{path}.bytes_hex"))
    digest = hashlib.sha256(snapshot).hexdigest()
    _need(snap["sha256"] == digest, f"{path}.sha256", "does not hash to recorded digest")
    _need(digest == host_sha, f"{path}.sha256", "does not match accepted staging digest")

    path = f"{where}.cpu_read"
    read = _object(row["cpu_read"], "snapshot_sha256 offset width value_hex", path)
    _need(read["snapshot_sha256"] == digest, f"{path}.snapshot_sha256", "wrong snapshot digest")
    _equal_int(read["offset"], OFFSET, f"{path}.offset")
    _equal_int(read["width"], width, f"{path}.width")
    observed = bytes.fromhex(_hex(read["value_hex"], width, f"{path}.value_hex"))
    _need(observed == snapshot[OFFSET:OFFSET + width], path, "payload read disagrees with snapshot")

    return {"seq": seq, "operation_id": operation_id, "length": LENGTH,
            "guest_snapshot_sha256": digest,
            "cpu_read": {"offset": OFFSET, "width": width, "matches_snapshot": True}}


def verify(accepted_json: bytes, receipts_json: bytes) -> dict:
    """Return an allowlisted report, or raise EvidenceError without a partial join."""
    accepted, pins = _accepted(accepted_json)
    incoming = _object(_decode(receipts_json, "receipts"), "schema delivery images", "receipts")
    _need(incoming["schema"] == RECEIPTS_SCHEMA, "receipts.schema", "unsupported schema")
    _need(incoming["delivery"] == DELIVERY, "receipts.delivery", "offline replay required")
    batches = _array(incoming["images"], len(pins), "receipts.images")

    images = []
    for index, (pin, batch) in enumerate(zip(pins, batches), 1):
        where = f"receipts.images slot {index}"
        _object(batch, "role image_sha256 receipts", where)
        _need(batch["role"] == pin["role"], f"{where}.role", "does not match ordered image pin")
        _need(batch["image_sha256"] == pin["image_sha256"], f"{where}.image_sha256",
              "does not match image pin")
        rows = _array(batch["receipts"], len(PLAN), f"{where}.receipts")
        checked = []
        for seq, ((operation_id, width), host, row) in enumerate(zip(PLAN, accepted, rows), 1):
            checked.append(_checked_row(row, host, pin["image_sha256"], seq,
                                        operation_id, width, f"{where}, receipt slot {seq}"))
        images.append({"role": pin["role"], "image_sha256": pin["image_sha256"], "matches": checked})

    return {"schema": REPORT_SCHEMA, "result": "content-consistent",
            "scope": "offline-software-content-only", "delivery": DELIVERY,
            "physical_binding": "not-established", "simultaneity": "not-established",
            "accepted": accepted, "images": images}


def _read_file(name, where):
    try:
        path = Path(name)
        _need(path.is_file(), where, "expected a regular local evidence file")
        with path.open("rb") as stream:
            return stream.read(MAX_JSON_BYTES + 1)
    except (OSError, ValueError) as exc:
        if isinstance(exc, EvidenceError):
            raise
        raise EvidenceError(f"{where}: could not read evidence file") from None


def main(argv=None) -> int:
    paths = sys.argv[1:] if argv is None else argv
    if len(paths) != 2:
        print("usage: python3 wire_identity.py ACCEPTED.json RECEIPTS.json", file=sys.stderr)
        return 2
    try:
        report = verify(_read_file(paths[0], "manifest"), _read_file(paths[1], "receipts"))
    except EvidenceError as exc:
        print(f"wire_identity: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())

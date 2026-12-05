"""Verify saved W25 -> W26 loader evidence. Never run a loader or touch a device."""

import hashlib
import json
import os
import re
import stat
from contextlib import contextmanager
from dataclasses import dataclass


class CheckError(ValueError):
    """Inconsistent, incomplete, or unreadable evidence."""


W25_PAIR_SHA256 = "489d2a2dc81a4ba9b5540b029065e9f574048cacafb78834e49ee2148afb854d"
DESCRIPTOR_OFFSET = 0x6400
FLIP_AT = 0x124
MAX_BYTES = 64 * 1024 * 1024  # Per full buffer, not a firmware allocation limit.
MAX_JSON = 256 * 1024
_BLOCK = 64 * 1024
_FILL = b"\xa5" * _BLOCK

# In PAIR terminology build.parent is the predecessor; loader.rows.parent
# denotes the frozen comparator. Do not source the predecessor from that row.
_CASES = {
    "candidate": ("W26", "W26"),
    "repeated": ("W26", "W26"),
    "previous": ("W25", "W25"),
    "mixed-code": ("W26", "comparison"),
    "mixed-data": ("comparison", "W26"),
    "parent-code-new-data": ("W25", "W26"),
    "new-code-parent-data": ("W26", "W25"),
    "corrupt-data-payload": ("W26", "damaged"),
}
_SPANS = (("input_code", "before_code", "copied"),
          ("input_data", "before_data", "published_data"))
_ROLES = tuple(k for span in _SPANS for k in span)
_SUMMARY_ROLES = dict(code="input_code", data="input_data", copied="copied",
                      runtime_data="published_data")
_ACCEPTED = dict(result=0, requests=2, checked_pair=True, copies=2, io_reads=19,
                 io_writes=14, module_pins=1, random_calls=1, published=True, exposed=True)
_REFUSED = dict(result=-22, requests=2, checked_pair=False, copies=0, io_reads=0,
                io_writes=0, module_pins=0, random_calls=0, published=False, exposed=False)
_HEADER = dict(schema="w26-loader-v1", fixture="healthy-initialized-cpu-owned",
               device_io="mocked by checked Linux C harness", physical=False,
               production_selected=False, raw_data_descriptor_offset=DESCRIPTOR_OFFSET)


@dataclass(frozen=True)
class _Photo:
    sha256: str
    length: int


def _need(ok, at):
    if not ok:
        raise CheckError(at)


def _same(got, want, at):
    _need(type(got) is type(want) and got == want, f"{at}: expected {want!r}")


def _fields(got, expected, at, *, partial=False):
    for k, v in expected.items():
        if not partial or k in got:
            _same(got.get(k), v, f"{at}.{k}")


def _obj(value, at):
    _need(type(value) is dict, f"{at}: expected an object")
    return value


def _subset(obj, names, at):
    _need(len(obj) <= len(names) and obj.keys() <= names, f"{at}: unexpected fields")


def _hex(value, at):
    _need(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value),
          f"{at}: expected lowercase SHA-256")
    return value


def _length(n, cap, at):
    _need(type(n) is int and 0 < n <= cap, f"{at}: invalid byte length (1..{cap})")
    return n


def _document(raw, at, pin=None):
    _need(type(raw) is bytes, f"{at}: expected UTF-8 JSON bytes")
    _length(len(raw), MAX_JSON, at)
    if pin is not None:
        _same(hashlib.sha256(raw).hexdigest(), _hex(pin, f"{at} trusted pin"), f"{at} hash")

    def unique(pairs):
        out = {}
        for k, v in pairs:
            _need(k not in out, f"{at}: duplicate JSON key {k!r}")
            out[k] = v
        return out

    def integer(token):
        _need(len(token) <= 21, f"{at}: oversized JSON integer")
        return int(token)

    def bad_constant(token):
        raise CheckError(f"{at}: invalid JSON constant {token}")

    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                           parse_int=integer, parse_constant=bad_constant)
    except CheckError:
        raise
    except (ValueError, RecursionError) as exc:
        raise CheckError(f"{at}: invalid JSON") from exc
    return _obj(value, at)


def _file_identity(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


@contextmanager
def _regular_file(path, cap, at):
    """Read-only; reject nonregular files and detect ordinary concurrent changes."""
    fd = None
    try:
        path = os.fspath(path)
        st = os.stat(path, follow_symlinks=False)
        _need(stat.S_ISREG(st.st_mode), f"{at}: expected a regular local file")
        _length(st.st_size, cap, at)
        flags = (os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
                 | getattr(os, "O_NOFOLLOW", 0))
        fd = os.open(path, flags)
        identity = _file_identity(st)
        _need(_file_identity(os.fstat(fd)) == identity, f"{at}: file changed before read")
        with os.fdopen(fd, "rb") as stream:
            fd = None
            yield stream, st.st_size
            _need(_file_identity(os.fstat(stream.fileno())) == identity,
                  f"{at}: file changed during read")
    except CheckError:
        raise
    except (OSError, TypeError, ValueError) as exc:
        raise CheckError(f"{at}: could not read local evidence file") from exc
    finally:
        if fd is not None:
            os.close(fd)


def _json_file(path, at):
    with _regular_file(path, MAX_JSON, at) as (stream, length):
        raw = stream.read(length + 1)
        _same(len(raw), length, f"{at} file length")
        return raw


def _fingerprint(chunks, at, flip):
    digest = hashlib.sha256()
    altered = hashlib.sha256() if flip else None
    n = 0
    for raw in chunks:
        block = memoryview(raw)
        _length(n + len(block), MAX_BYTES, at)
        digest.update(block)
        if altered is not None:
            pos = FLIP_AT - n
            if 0 <= pos < len(block):
                altered.update(block[:pos])
                altered.update(bytes((block[pos] ^ 1,)))
                altered.update(block[pos + 1:])
            else:
                altered.update(block)
        n += len(block)
    _length(n, MAX_BYTES, at)
    if altered is not None:
        _need(n > FLIP_AT, f"{at}: corruption offset outside DATA")
    return _Photo(digest.hexdigest(), n), altered.hexdigest() if flip else None


def _snapshot(value, paths, at, flip):
    if not paths:
        _need(type(value) is bytes, f"{at}: expected a complete byte snapshot")
        return _fingerprint((value,), at, flip)
    with _regular_file(value, MAX_BYTES, at) as (stream, length):
        photo, flipped = _fingerprint(iter(lambda: stream.read(_BLOCK), b""), at, flip)
        _same(photo.length, length, f"{at} file length")
        return photo, flipped


def _prefill(n):
    digest = hashlib.sha256()
    blocks, remainder = divmod(n, _BLOCK)
    for _ in range(blocks):
        digest.update(_FILL)
    digest.update(_FILL[:remainder])
    return digest.hexdigest()


def _pair_parts(pair, at):
    _fields(pair, dict(physical=False, production_selected=False), at)
    loader = _obj(pair.get("loader"), f"{at}.loader")
    _fields(loader, dict(production_selected=False), f"{at}.loader")
    _fields(loader, dict(raw_data_descriptor_offset=DESCRIPTOR_OFFSET), f"{at}.loader",
            partial=True)
    return (_obj(pair.get("build"), f"{at}.build"), loader,
            _obj(loader.get("rows"), f"{at}.loader.rows"))


def _pins(row, at, *, runtime):
    keys = ("code", "data", "runtime_data") if runtime else ("code", "data")
    return {key: _hex(row.get(key), f"{at}.{key}") for key in keys}


def _audit_summary(summary, photos, measures, at):
    _fields(summary, {k: photos[v].sha256 for k, v in _SUMMARY_ROLES.items()}, at,
            partial=True)
    _fields(summary, measures, at, partial=True)
    for key, n in _obj(summary.get("lengths", {}), f"{at}.lengths").items():
        _need(key in _SUMMARY_ROLES and key in summary, f"{at}: length without digest")
        _same(n, photos[_SUMMARY_ROLES[key]].length, f"{at}.lengths.{key}")


def _capture(row, samples, paths, data_source, at):
    lengths = _obj(row.get("lengths", {}), f"{at}.lengths")
    _need(lengths.keys() == set(_ROLES).intersection(row), f"{at}: need a length per digest")
    photos, byte_roles = {}, []
    flipped = None
    for key in _ROLES:
        loc = f"{at}.{key}"
        photo = None
        if key in row:
            photo = _Photo(_hex(row[key], loc), _length(lengths[key], MAX_BYTES, loc))
        if key in samples:
            flip = key == "input_data" and data_source in ("W26", "damaged")
            observed, alternate = _snapshot(samples[key], paths, loc, flip)
            if photo is not None:
                _same(observed, photo, f"{loc} snapshot vs digest photo")
            photo = observed
            byte_roles.append(key)
            if flip:
                flipped = alternate
        _need(photo is not None, f"{loc}: missing digest photo or complete snapshot")
        photos[key] = photo
    return photos, byte_roles, flipped


def _verify(w25_pair, w26_pair, loader, *, w25_sha256, w26_sha256, loader_sha256,
            samples, paths):
    w25_sha256 = _hex(w25_sha256, "trusted W25 PAIR pin")
    w26_sha256 = _hex(w26_sha256, "trusted W26 PAIR pin")
    w25 = _document(w25_pair, "W25 PAIR", w25_sha256)
    w26 = _document(w26_pair, "W26 PAIR", w26_sha256)
    receipt = _document(loader, "LOADER", loader_sha256)
    old_build, old_loader, old_rows = _pair_parts(w25, "W25")
    new_build, new_loader, new_rows = _pair_parts(w26, "W26")
    observer = _hex(old_loader.get("binary"), "W25 loader.binary")
    source = _hex(old_loader.get("kernel_source"), "W25 loader.kernel_source")
    _fields(new_loader, dict(binary=observer, kernel_source=source), "W26 loader")
    header = dict(_HEADER, pair=w26_sha256, previous=w25_sha256, observer=observer, source=source)
    _subset(receipt, {*header, "cases"}, "LOADER")
    _fields(receipt, header, "LOADER")

    old_row = _obj(old_rows.get("candidate"), "W25 candidate")
    anchors = {
        "W25": _pins(old_row, "W25 candidate", runtime=True),
        "comparison": _pins(_obj(old_rows.get("parent"), "W25 comparator"),
                            "W25 comparator", runtime=False),
        "W26": _pins(_obj(new_rows.get("candidate"), "W26 candidate"),
                     "W26 candidate", runtime=True),
    }
    code = {g: pin["code"] for g, pin in anchors.items()}
    data = {g: pin["data"] for g, pin in anchors.items()}
    corrupt_row = _obj(new_rows.get("corrupt-data-payload"), "W26 corrupt-data-payload")
    data["damaged"] = _hex(corrupt_row.get("data"), "W26 corruption DATA pin")
    _need(len(set(code.values())) == len(code), "generation CODE pins must be distinct")
    _need(len(set(data.values())) == len(data), "generation and damaged DATA pins must be distinct")
    _fields(old_build, dict(code=code["W25"], data=data["W25"]), "W25 build")
    _fields(new_build, dict(code=code["W26"], data=data["W26"], parent=w25_sha256,
                            parent_code=code["W25"], parent_data=data["W25"]), "W26 build")
    if "parent" in new_rows:  # Optional legacy comparator summary; never a trust root.
        _fields(_obj(new_rows["parent"], "W26 comparator"), anchors["comparison"], "W26 comparator")

    cases = _obj(receipt.get("cases"), "LOADER.cases")
    _need(cases.keys() == _CASES.keys(), "LOADER: expected exactly the eight case labels")
    samples = {} if samples is None else _obj(samples, "snapshots")
    _subset(samples, set(_CASES), "snapshots")
    mixed = _obj(w26.get("mixed", {}), "W26 mixed")
    sizes, prefill, runs = {}, {}, set()
    measured, refused, byte_checks, digest_only, sidecars, flip_checks = [], [], [], [], [], []

    for label, (cs, ds) in _CASES.items():
        at = f"LOADER.cases.{label}"
        row = _obj(cases[label], at)
        _subset(row, {*_ROLES, "lengths", "run_id", "measurements"}, at)
        run = row.get("run_id")
        _need(type(run) is str and re.fullmatch(r"[A-Za-z0-9._-]{1,64}", run), f"{at}: invalid run_id")
        _need(run not in runs, f"{at}: reused run_id")
        runs.add(run)
        accepted = cs == ds
        expected = _ACCEPTED if accepted else _REFUSED
        measure = _obj(row.get("measurements"), f"{at}.measurements")
        _need(measure.keys() == expected.keys(), f"{at}: wrong measurement fields")
        _fields(measure, expected, f"{at} {'acceptance' if accepted else 'pre-copy refusal'}")

        extra = _obj(samples.get(label, {}), f"snapshots.{label}")
        _subset(extra, {*_ROLES, "row_json"}, f"snapshots.{label}")
        if "row_json" in extra:
            loc = f"snapshots.{label}.row_json"
            raw = _json_file(extra["row_json"], loc) if paths else extra["row_json"]
            sidecar = _document(raw, loc)
            _need(sidecar.keys() == measure.keys(), f"{loc}: wrong measurement fields")
            _fields(sidecar, measure, loc)
            sidecars.append(label)
        photos, from_bytes, flipped = _capture(row, extra, paths, ds, at)
        byte_checks.extend((label, k) for k in from_bytes)
        digest_only.extend((label, k) for k in _ROLES if k not in from_bytes)
        for key, p in photos.items():
            _same(p.length, sizes.setdefault(p.sha256, p.length), f"{at}.{key} digest length")
        _fields({k: photos[k].sha256 for k in ("input_code", "input_data")},
                dict(input_code=code[cs], input_data=data[ds]), f"{at} input provenance")
        _need(photos["input_data"].length > DESCRIPTOR_OFFSET, f"{at}: descriptor outside raw DATA")
        if flipped is not None:
            other = "W26" if ds == "damaged" else "damaged"
            _same(flipped, data[other], f"{at} one-bit payload corruption")
            flip_checks.append(label)

        for inp, before, after in _SPANS:
            n = photos[inp].length
            _same(photos[before].length, n, f"{at}.{before} capacity")
            _same(photos[after].length, n, f"{at}.{after} capacity")
            if n not in prefill:
                prefill[n] = _prefill(n)
            _same(photos[before].sha256, prefill[n], f"{at}.{before} 0xa5 prefill")
            if not accepted:
                _same(photos[after], photos[before], f"{at}.{after} refused buffer changed")
        if accepted:
            _same(photos["copied"], photos["input_code"], f"{at} copied CODE")
            runtime = photos["published_data"]
            _same(runtime.sha256, anchors[cs]["runtime_data"], f"{at} initialized runtime DATA")
            _need(runtime not in (photos["input_data"], photos["before_data"]),
                  f"{at}: runtime DATA is raw DATA or still prefill")
            measured.append(label)
        else:
            refused.append(label)

        # Published PAIR summaries are checked for consistency, not used as captures.
        if label in new_rows:
            _audit_summary(_obj(new_rows[label], f"W26 {label}"), photos, measure, f"W26 {label}")
        if label == "previous":
            _audit_summary(old_row, photos, measure, "W25 candidate")
        if label in mixed:
            _fields(_obj(mixed[label], f"W26 mixed.{label}"), measure, f"W26 mixed.{label}", partial=True)

    _same(sizes[data["damaged"]], sizes[data["W26"]], "corruption must preserve DATA length")
    return dict(accepted=tuple(measured), refused=tuple(refused),
                snapshots_checked=tuple(byte_checks), digest_photos_only=tuple(digest_only),
                row_json_checked=tuple(sidecars), corruption_checked_from=tuple(flip_checks),
                corruption_relation="snapshot-verified" if flip_checks else "trusted-pin-only")


def verify(w25_pair, w26_pair, loader, *, w26_sha256, w25_sha256=W25_PAIR_SHA256,
           snapshots=None, loader_sha256=None):
    """Check in-memory evidence (bytes); a custom W25 trust pin permits synthetic tests."""
    return _verify(w25_pair, w26_pair, loader, w25_sha256=w25_sha256, w26_sha256=w26_sha256,
                   loader_sha256=loader_sha256, samples=snapshots, paths=False)


def actual_inputs(w25_pair_path, w26_pair_path, loader_path, *, w26_sha256,
                  snapshot_paths=None, loader_sha256=None):
    """Check explicit local file paths; anchor W25 to the recorded W25 PAIR pin."""
    return _verify(_json_file(w25_pair_path, "W25 PAIR"), _json_file(w26_pair_path, "W26 PAIR"),
                   _json_file(loader_path, "LOADER"), w25_sha256=W25_PAIR_SHA256,
                   w26_sha256=w26_sha256, loader_sha256=loader_sha256,
                   samples=snapshot_paths, paths=True)

"""Offline store-trace and byte-image oracle for the W28 setup proposal."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import NamedTuple, Sequence

_FIXED = 0x3E901B98
_REL_LO, _REL_END = 0x7D4, 0x7F0
_SIZES = (0x38, _REL_END - _REL_LO)
_WINDOWS = ("fixed", "relative")
_U32_END = 1 << 32
_COLD = ("boot", "small_ptr", "small_clear", "regular_ptr", "finish")
_TAKES_VALUE = ("small_ptr", "regular_ptr", "finish")


class Image(NamedTuple):
    fixed: bytes
    relative: bytes


class Case(NamedTuple):
    mode: str
    gp: int
    values: tuple[int, ...]
    before: Image


class Store(NamedTuple):
    address: int
    width: int  # bytes
    value: int


class Observation(NamedTuple):
    site: str
    writes: tuple[Store, ...]
    after: Image


class Mismatch(ValueError):
    """An observation does not match the native store projection."""


class _Field(NamedTuple):
    window: int
    role: str
    store: Store


# Store-only projection of s2:25–39 and, independently, s3:59–79.
_DESC = tuple(_Field(0, role, Store(addr, 4, val)) for addr, role, val in (
    (0x3E901B9C, "descriptor-id",   28), (0x3E901BA0, "descriptor-zero", 0),
    (0x3E901BA8, "descriptor-id",   29), (0x3E901BAC, "descriptor-zero", 0),
    (0x3E901BB8, "descriptor-id",   19), (0x3E901BBC, "descriptor-zero", 0),
    (0x3E901BC4, "descriptor-id",   20), (0x3E901BC8, "descriptor-zero", 0),
))


def _expected(site, gp, value):
    if site in ("stand", "boot"):
        return _DESC
    # s3:82, 91–92, 94, 119–122. Do not derive this trace from the C hook.
    if site == "small_ptr":
        return (_Field(1, "pointer", Store(gp + 0x7E0, 4, value)),)
    if site == "small_clear":
        return (_Field(0, "fixed-cursor", Store(0x3E901BA4, 2, 0)),
                _Field(1, "gp-cursor", Store(gp + 0x7D8, 2, 0)))
    if site == "regular_ptr":
        return (_Field(1, "pointer", Store(gp + 0x7DC, 4, value)),)
    assert site == "finish"
    return (_Field(0, "pointer", Store(0x3E901BC0, 4, value)),
            _Field(0, "fixed-cursor", Store(0x3E901BB4, 2, 0)),
            _Field(1, "gp-cursor", Store(gp + 0x7EC, 2, 0)))


def _u32(n):
    return type(n) is int and 0 <= n < _U32_END


def _check_image(image):
    if not isinstance(image, Image) or any(
        type(part) is not bytes or len(part) != size for part, size in zip(image, _SIZES)
    ):
        raise ValueError("SRAM image needs 56 fixed bytes and 28 gp-relative bytes")


def _scenario(case):
    gp = case.gp
    if not _u32(gp) or gp % 4 or gp + _REL_END > _U32_END:
        raise ValueError("gp must be word aligned, with a non-wrapping u32 window")
    if _FIXED < gp + _REL_END and gp + _REL_LO < _FIXED + _SIZES[0]:
        raise ValueError("gp-relative and fixed SRAM windows overlap")
    _check_image(case.before)
    if case.mode == "cold":
        sites = _COLD
    elif case.mode in ("stand",) + _COLD:
        sites = (case.mode,)
    else:
        raise ValueError("unknown setup mode")
    value_sites = [site for site in sites if site in _TAKES_VALUE]
    if (not isinstance(case.values, tuple) or len(case.values) != len(value_sites)
            or not all(map(_u32, case.values))):
        raise ValueError(f"{case.mode} needs {len(value_sites)} u32 value(s)")
    values = dict(zip(value_sites, case.values))
    return (_FIXED, gp + _REL_LO), tuple((site, values.get(site, 0)) for site in sites)


def _byte_delta(bases, before, after):
    return [[base + i, old, new]
            for base, a, b in zip(bases, before, after)
            for i, (old, new) in enumerate(zip(a, b)) if old != new]


def _valid_store(event):
    return (isinstance(event, Store) and _u32(event.address) and type(event.width) is int
            and event.width in (1, 2, 4) and _u32(event.value)
            and event.value < 1 << (8 * event.width))


def verify(case: Case, observed: Sequence[Observation]) -> dict:
    """Check full per-site ordered stores AND independent after-images, then report deltas."""
    bases, steps = _scenario(case)
    if len(observed) != len(steps):
        raise Mismatch(f"site count: expected {len(steps)}, got {len(observed)}")
    before, reports = case.before, []
    for (site, value), obs in zip(steps, observed):
        if obs.site != site:
            raise Mismatch(f"expected site {site}, got {obs.site!r}")
        fields = _expected(site, case.gp, value)
        if len(obs.writes) != len(fields):
            raise Mismatch(f"{site} write count: expected {len(fields)}, got {len(obs.writes)}")
        _check_image(obs.after)
        expected = [bytearray(part) for part in before]
        report = []
        for index, (field, got) in enumerate(zip(fields, obs.writes), 1):
            want = field.store
            if not _valid_store(got) or got != want:
                raise Mismatch(f"{site} write #{index}: expected {want!r}, got {got!r}")
            address, width, v = want
            region = field.window
            offset = address - bases[region]
            span = slice(offset, offset + width)
            expected[region][span] = v.to_bytes(width, "little")
            old = int.from_bytes(before[region][span], "little")
            new = int.from_bytes(obs.after[region][span], "little")
            report.append(dict(role=field.role, window=_WINDOWS[region], address=address,
                               width=width, before=old, after=new, changed=(old != new)))
        drift = _byte_delta(bases, expected, obs.after)
        if drift:
            address, want_byte, got_byte = drift[0]
            raise Mismatch(f"{site} SRAM byte {address:#010x}: "
                           f"expected {want_byte:#04x}, got {got_byte:#04x}")
        reports.append(dict(site=site, fields=report,
                            changed_fields=[f["address"] for f in report if f["changed"]],
                            changed_bytes=_byte_delta(bases, before, obs.after)))
        before = obs.after
    return dict(mode=case.mode, gp=case.gp, stages=reports,
                net_changed_bytes=_byte_delta(bases, case.before, before))


def hosted_observations(path, case: Case) -> tuple[Observation, ...]:
    """Collect from a trusted local W28_HOSTED build; addresses are only buffer indexes."""
    import ctypes as c

    bases, steps = _scenario(case)
    lib = c.CDLL(str(Path(path).resolve(strict=True)))
    sink_type = c.CFUNCTYPE(None, c.c_uint32, c.c_uint, c.c_uint32)

    def bind(name, *args):
        try:
            fn = getattr(lib, name)
        except AttributeError as exc:
            raise ValueError(f"not a hosted proposal library: missing {name}") from exc
        fn.argtypes, fn.restype = args, None
        return fn

    set_sink = bind("w28_host_set_store", sink_type)
    descriptors = bind("w28_descriptors")
    pointer = bind("w28_pointer", c.c_uint32, c.c_uint32)
    clear = bind("w28_clear_small", c.c_uint32)
    finish = bind("w28_finish", c.c_uint32, c.c_uint32)
    memory = [bytearray(part) for part in case.before]
    writes, observations = [], []

    @sink_type
    def record(address, width, value):
        if len(writes) >= 9:  # Eight is the maximum valid site count; keep one excess.
            return
        writes.append(Store(address, width, value))
        if width in (1, 2, 4):
            for base, window in zip(bases, memory):
                i = address - base
                if 0 <= i <= len(window) - width:
                    for b in range(width):
                        window[i + b] = (value >> (8 * b)) & 0xFF
                    break
        # Bad stores stay in the trace; an out-of-window store never touches memory.

    set_sink(record)
    try:
        gp = case.gp
        for site, v in steps:
            writes.clear()
            if site in ("stand", "boot"):
                descriptors()
            elif site == "small_ptr":
                pointer(gp + 0x7E0, v)
            elif site == "small_clear":
                clear(gp)
            elif site == "regular_ptr":
                pointer(gp + 0x7DC, v)
            else:
                finish(gp, v)
            observations.append(Observation(site, tuple(writes), Image(*map(bytes, memory))))
    finally:
        set_sink(sink_type())
    return tuple(observations)


def _object(obj, *keys):
    if type(obj) is not dict or set(obj) != set(keys):
        raise ValueError(f"expected object keys: {', '.join(keys)}")
    return obj


def _array(obj, length=None):
    if type(obj) is not list or (length is not None and len(obj) != length):
        raise ValueError("expected JSON array" if length is None else f"expected {length} array items")
    return obj


def _image(obj):
    _object(obj, *_WINDOWS)
    parts = []
    for name, size in zip(_WINDOWS, _SIZES):
        text = obj[name]
        if type(text) is not str or len(text) != 2 * size:
            raise ValueError(f"{name} needs exactly {2 * size} hex digits")
        parts.append(bytes.fromhex(text))
    result = Image(*parts)
    _check_image(result)
    return result


def _observation(obj):
    _object(obj, "site", "writes", "after")
    writes = tuple(Store(*_array(row, 3)) for row in _array(obj["writes"]))
    return Observation(obj["site"], writes, _image(obj["after"]))


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON object key")
    return obj


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", type=Path, help="local JSON case; see README.md")
    parser.add_argument("--hosted-lib", type=Path, help="trusted local W28_HOSTED build")
    args = parser.parse_args(argv)
    try:
        limit = 64 * 1024
        with args.case.open("rb") as file:
            raw = file.read(limit + 1)
        if len(raw) > limit:
            raise ValueError("case exceeds 64 KiB")
        obj = json.loads(raw, object_pairs_hook=_unique)
        keys = ("mode", "gp", "values", "before")
        _object(obj, *keys if args.hosted_lib else keys + ("stages",))
        case = Case(obj["mode"], obj["gp"], tuple(_array(obj["values"])), _image(obj["before"]))
        if args.hosted_lib:
            observed = hosted_observations(args.hosted_lib, case)
        else:
            observed = tuple(map(_observation, _array(obj["stages"])))
        print(json.dumps(verify(case, observed), indent=2))
    except (OSError, ValueError, RecursionError) as exc:
        print(f"setup oracle: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Offline consistency checker for the bounded W29 init_memory record.

The v1 envelopes in README.md are proposal formats, not a decoder for a
mailbox or an assertion about the format of an existing capture.
"""

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
from typing import NamedTuple

PINS_SCHEMA = "w29-init-memory-pins/1"
CAPTURE_SCHEMA = "w29-init-memory-capture/1"
HOST_ONLY = "host-only"
PAIRED = "host-plus-replay"
U64 = (1 << 64) - 1
MAX_JSON = 2 << 20
MAX_ARTIFACT = 64 << 20
MAX_REPLY = 4096  # Envelope limit, not a protocol limit.
MODULES = ("mt76_module", "airoha_module")
VIEWS = ("candidate_elf", "stock_elf")
RAW = ("parent_code", "child_code", "shipping_code")
ROLES = MODULES + VIEWS + RAW

# s1:3,5-12; these addresses are software coordinates, never physical ones.
W28_CODE_SHA256 = "7df47b312ca6b9a4eda29e0ee14325d269b01b1a8dcae332c8f82f138bc8181c"
CODE_BASE = 0x84000000
ISLAND = (0x8405C000, 0x8405C800)
WIRE_LEN = 12


class Wrapper(NamedTuple):
    id: int
    entry: int
    width: int
    call: int
    inner: int
    span: int


WRAPPERS = (
    Wrapper(18, 0x8400FF88, 1, 0x8400FF90, 0x8400DCC0, 20),
    Wrapper(32, 0x8400FB84, 4, 0x8400FBA6, 0x8400E30E, 48),
    Wrapper(8, 0x8400FEBE, 4, 0x8400FEC4, 0x8400DBBE, 18),
    Wrapper(23, 0x8400FB2E, 4, 0x8400FB34, 0x8400E2BC, 18),
    Wrapper(7, 0x8400FEAC, 4, 0x8400FEB2, 0x8400DC0E, 18),
    Wrapper(12, 0x8400FF0C, 1, 0x8400FF14, 0x8400DACE, 20),
)


class Invalid(ValueError):
    """A missing, malformed, out-of-scope or inconsistent input."""


def _fail(where, why):
    raise Invalid(f"{where}: {why}")


def _keys(value, keys, where):
    if isinstance(keys, str):
        keys = keys.split()
    if type(value) is not dict or value.keys() != set(keys):
        _fail(where, "expected exactly these fields: " + ", ".join(sorted(keys)))


def _array(value, count, where):
    if type(value) is not list or len(value) != count:
        _fail(where, f"expected an array of {count} items")


def _same(value, expected, where):
    # Structural equality with no bool/int coercion and no ignored fields.
    if type(value) is not type(expected):
        _fail(where, "wrong type")
    if type(expected) is dict:
        _keys(value, expected, where)
        for key in expected:
            _same(value[key], expected[key], f"{where}.{key}")
    elif type(expected) is list:
        _array(value, len(expected), where)
        for i, item in enumerate(expected):
            _same(value[i], item, f"{where}[{i}]")
    elif value != expected:
        _fail(where, "does not match the pinned or required observation")


def _uint(value, where, limit=U64):
    if type(value) is not int or not 0 <= value <= limit:
        _fail(where, "expected a bounded unsigned integer")


def _bit(value, where):
    if type(value) is not bool:
        _fail(where, "expected a JSON boolean")


def _token(value, where):
    if type(value) is not str or not re.fullmatch(r"[A-Za-z0-9._:-]{1,64}", value):
        _fail(where, "expected a 1-64 character ASCII identifier")


def _hex(value, where, size=None):
    if (type(value) is not str or len(value) % 2 or
            (len(value) != 2 * size if size is not None else len(value) > 2 * MAX_REPLY) or
            not re.fullmatch(r"[0-9a-f]*", value)):
        _fail(where, "expected lowercase byte hex of the specified size")


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _document(raw, where):
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_JSON:
        _fail(where, "expected bounded UTF-8 JSON bytes")

    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                _fail(where, "duplicate JSON member")
            result[key] = value
        return result

    def integer(text):
        if len(text.lstrip("-")) > 20:
            _fail(where, "oversize JSON integer")
        return int(text)

    def other_number(_):
        _fail(where, "non-integer JSON number")

    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                          parse_int=integer, parse_float=other_number,
                          parse_constant=other_number)
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        _fail(where, "malformed UTF-8 JSON")


def _check_pins(pins):
    mode = pins.get("mode") if type(pins) is dict else None
    if mode not in (HOST_ONLY, PAIRED):
        _fail("pins.mode", "only host-only and separately recorded replay are supported")
    _keys(pins, "schema mode sha256 host steps" + (" replay" if mode == PAIRED else ""), "pins")
    _same(pins["schema"], PINS_SCHEMA, "pins.schema")
    hashes = pins["sha256"]
    _keys(hashes, ROLES if mode == PAIRED else MODULES, "pins.sha256")
    for role, value in hashes.items():
        _hex(value, f"pins.sha256.{role}", 32)
    if len(set(hashes.values())) != len(hashes):
        _fail("pins.sha256", "artifact roles must have distinct digests")

    h = pins["host"]
    _keys(h, "recording thread caller provider call_pc ret_pc result irq_enabled doorbell v2_seq", "pins.host")
    for key in ("recording", "thread"):
        _token(h[key], f"pins.host.{key}")
    for key in ("call_pc", "ret_pc", "doorbell", "v2_seq"):
        _uint(h[key], f"pins.host.{key}", U64 - len(WRAPPERS) if key == "doorbell" else U64)
    if h["result"] is not None:
        _same(h["result"], 0, "pins.host.result")
    _bit(h["irq_enabled"], "pins.host.irq_enabled")
    for role in ("caller", "provider"):
        where = f"pins.host.{role}"
        _keys(h[role], "section base start end", where)
        for key, value in h[role].items():
            _uint(value, f"{where}.{key}")

    _array(pins["steps"], len(WRAPPERS), "pins.steps")
    joins = set()
    for i, (step, wrap) in enumerate(zip(pins["steps"], WRAPPERS)):
        where = f"pins.steps[{i}]"
        _keys(step, "id join request_hex reply_hex irq_before irq_wait", where)
        _same(step["id"], wrap.id, where + ".id")
        _token(step["join"], where + ".join")
        if step["join"] in joins:
            _fail(where + ".join", "not unique in this recording")
        joins.add(step["join"])
        _hex(step["request_hex"], where + ".request_hex", WIRE_LEN)
        _hex(step["reply_hex"], where + ".reply_hex")
        _bit(step["irq_before"], where + ".irq_before")
        _bit(step["irq_wait"], where + ".irq_wait")

    if mode == PAIRED:
        r = pins["replay"]
        _keys(r, "recording wrapper_views", "pins.replay")
        _token(r["recording"], "pins.replay.recording")
        if h["recording"] == r["recording"]:
            _fail("pins.replay.recording", "must be separately identified")
        _keys(r["wrapper_views"], VIEWS, "pins.replay.wrapper_views")
        for role, views in r["wrapper_views"].items():
            _array(views, len(WRAPPERS), f"pins.replay.wrapper_views.{role}")
            for i, view in enumerate(views):
                where = f"pins.replay.wrapper_views.{role}[{i}]"
                _keys(view, "section offset", where)
                _uint(view["section"], where + ".section")
                _uint(view["offset"], where + ".offset")


class _Elf:
    """Only bounded little-endian ELF headers and executable file sections."""

    def __init__(self, data, role, module):
        if module:
            header = struct.Struct("<16sHHIQQQIHHHHHH")
            self.shdr = struct.Struct("<IIQQQQIIQQ")
            cls, machine, types = 2, 183, (1,)  # ELF64 AArch64 ET_REL
        else:
            header = struct.Struct("<16sHHIIIIIHHHHHH")
            self.shdr = struct.Struct("<IIIIIIIIII")
            cls, machine, types = 1, 243, (1, 2, 3)  # ELF32 RISC-V reference
        self.data, self.role = data, role
        self.header_size = header.size
        if len(data) < header.size or data[:7] != b"\x7fELF" + bytes((cls, 1, 1)):
            _fail(role, "wrong ELF class, byte order or identification")
        (_, kind, actual_machine, version, _, _, shoff, _, ehsize, _, _, shsize,
         count, _) = header.unpack_from(data)
        if (kind not in types or actual_machine != machine or version != 1 or
                ehsize != header.size or shsize != self.shdr.size or
                not 1 <= count < 0xff00 or not header.size <= shoff <= len(data) or
                count * shsize > len(data) - shoff):
            _fail(role, "wrong ELF type/machine or unsupported section table")
        self.shoff, self.count = shoff, count

    def text(self, index):
        if not 0 < index < self.count:
            _fail(self.role, "executable section index out of bounds")
        _, kind, flags, _, off, size, _, _, _, _ = self.shdr.unpack_from(
            self.data, self.shoff + index * self.shdr.size)
        table_end = self.shoff + self.count * self.shdr.size
        if (kind != 1 or flags & 6 != 6 or flags & 0x800 or
                not self.header_size <= off <= len(self.data) or
                not 0 < size <= len(self.data) - off or
                (off < table_end and off + size > self.shoff)):
            _fail(self.role, "expected an uncompressed executable allocated file section")
        return self.data[off:off + size]


def _host_sites(h, elfs):
    def extent(elf, site):
        text = elf.text(site["section"])
        base, first, end = site["base"], site["start"], site["end"]
        if (base % 4 or first % 4 or end % 4 or not first < end <= len(text) or
                base + len(text) > U64 + 1):
            _fail(elf.role, "invalid pinned runtime extent")
        return text, base, first, end

    def word(region, pc, where):
        text, base, first, end = region
        offset = pc - base
        if pc % 4 or not first <= offset <= end - 4:
            _fail(where, "PC not an aligned instruction in its pinned extent")
        return struct.unpack_from("<I", text, offset)[0]

    caller = extent(elfs[MODULES[0]], h["caller"])
    provider = extent(elfs[MODULES[1]], h["provider"])
    if max(caller[1], provider[1]) < min(caller[1] + len(caller[0]), provider[1] + len(provider[0])):
        _fail("pins.host", "runtime text placements overlap")
    link, entry = h["call_pc"] + 4, provider[1] + provider[2]
    call = word(caller, h["call_pc"], "pins.host.call_pc")
    word(caller, link, "caller link")
    if call & 0xfc000000 != 0x94000000 and call & 0xfffffc1f != 0xd63f0000:
        _fail("pins.host.call_pc", "not an AArch64 BL or BLR")
    if word(provider, h["ret_pc"], "pins.host.ret_pc") != 0xd65f03c0:
        _fail("pins.host.ret_pc", "not an AArch64 RET x30")
    return entry, link


def _code_views(pins, artifacts, elfs):
    parent, child = (artifacts[role] for role in RAW[:2])
    lo, hi = (address - CODE_BASE for address in ISLAND)
    if len(parent) != len(child) or len(parent) < hi:
        _fail("raw CODE", "parent and child must share a complete software coordinate range")
    if any(parent[lo:hi]):
        _fail("parent_code", "W29 island is not zero in the direct parent")
    edits = [(w.entry, w.entry + 4) for w in WRAPPERS if w.id != 32]
    edits += [(0x8400FBA4, 0x8400FBAA), ISLAND]
    previous = 0
    for start, end in sorted(edits):
        start -= CODE_BASE
        end -= CODE_BASE
        if parent[previous:start] != child[previous:start]:
            _fail("child_code", "a byte changed outside the W29 edit ranges")
        if parent[start:end] == child[start:end]:
            _fail("child_code", "a required W29 edit region is unchanged")
        previous = end
    if parent[previous:] != child[previous:]:
        _fail("child_code", "a byte changed after the W29 island")

    for role, raw in zip(VIEWS, (child, parent)):
        views = pins["replay"]["wrapper_views"][role]
        sections = {}
        for view, w in zip(views, WRAPPERS):
            section, offset = view["section"], view["offset"]
            if section not in sections:
                sections[section] = elfs[role].text(section)
            start = w.entry - CODE_BASE
            if offset % 2 or offset + w.span > len(sections[section]):
                _fail(role, f"out-of-bounds or unaligned view for wrapper {w.id}")
            if sections[section][offset:offset + w.span] != raw[start:start + w.span]:
                _fail(role, f"wrapper {w.id} does not match its designated raw CODE slice")


def _wire(hex_text):
    return {"wire_len": len(hex_text) // 2, "wire_hex": hex_text}


def _host_record(pins, entry, link):
    h = pins["host"]
    events = []

    def event(kind, **fields):
        events.append(dict(n=len(events), event=kind, thread=h["thread"], **fields))

    event("caller.call", caller="mt76_npu_init", callee="init_memory", pc=h["call_pc"],
          target=entry, lr=link, irq_enabled=h["irq_enabled"])
    event("provider.enter", pc=entry, lr=link, irq_enabled=h["irq_enabled"])
    for i, step in enumerate(pins["steps"], 1):
        key = dict(step=i, id=step["id"], join=step["join"])
        request = _wire(step["request_hex"])
        counters = dict(doorbell=h["doorbell"] + i - 1, v2_seq=h["v2_seq"])
        before = step["irq_before"]
        event("transport.send", **key, op="SET", request=request, irq_enabled=before, **counters)
        event("wait.enter", **key, irq_enabled=before)
        event("wait.response", **key, response=_wire(step["reply_hex"]), irq_enabled=step["irq_wait"])
        event("wait.leave", **key, irq_enabled=before)
        counters["doorbell"] += 1
        event("transport.return", **key, status=0, request=request, irq_enabled=before, **counters)
    event("provider.return", pc=h["ret_pc"], target=link, lr=link,
          result=h["result"], irq_enabled=h["irq_enabled"])
    event("caller.resume", pc=link, irq_enabled=h["irq_enabled"])
    return dict(origin="compiled-linux-aarch64", recording=h["recording"],
                modules={role: pins["sha256"][role] for role in MODULES}, events=events)


def _replay_record(pins):
    steps = []
    for i, (step, w) in enumerate(zip(pins["steps"], WRAPPERS), 1):
        request = step["request_hex"]
        value = int.from_bytes(bytes.fromhex(request)[8:8 + w.width], "little")
        steps.append(dict(step=i, id=w.id, join=step["join"], op="SET",
                          request_before=_wire(request), request_after=_wire(request),
                          reader=dict(before_hex=request, after_hex=request, offset=8,
                                      width=w.width, value=value),
                          native=dict(wrapper_pc=w.entry, inner_pc=w.inner, lr=w.call + 4,
                                      transfer="txcheck-no-link-tail" if w.id == 32 else "native-call"),
                          response=_wire(step["reply_hex"])))
    return dict(origin="offline-replay", recording=pins["replay"]["recording"],
                host_recording=pins["host"]["recording"], raw_code=dict(
                    role="child_code", base=CODE_BASE, sha256=pins["sha256"]["child_code"]), steps=steps)


def _older_comparison(facts):
    # Only facts available at summary granularity, never missing trace fields.
    tx6 = dict(caller="mt76_npu_init", callee="init_memory", steps=6, wire_len=12,
               doorbell_advanced=True, v2_advanced=False)
    return {
        "policy": "context only; no provenance inherited",
        "tx6": {"evidence": "s1:14; s2:13-19,53-68", "kind": "older compiled-provider summary",
                "agrees": [key for key in tx6 if facts[key] == tx6[key]],
                "differs": [key for key in tx6 if facts[key] != tx6[key]],
                "not_compared": ["module and image identities", "per-step wire bytes and replies",
                                 "call/return PCs", "wait and IRQ samples"]},
        "tx5p1": {"evidence": "s1:14; s3:6", "kind": "compiled control path with a bootstrap helper"},
        "w28": {"evidence": "s1:14", "kind": "bootstrap helper",
                "wait_limit": "CPU observations around zero/publish/delay/reread, not producer identity or Linux transfer"},
    }


def _check_records(pins, pins_sha, capture, artifacts):
    """Consistency checks after the public pin admission; also unit-testable."""
    paired = pins["mode"] == PAIRED
    _keys(artifacts, pins["sha256"], "local artifacts")
    for role, data in artifacts.items():
        if type(data) is not bytes or not 0 < len(data) <= MAX_ARTIFACT:
            _fail(role, "expected bounded non-empty local file bytes")
        _same(_sha(data), pins["sha256"][role], f"{role}.sha256")
        if role in RAW and data.startswith(b"\x7fELF"):
            _fail(role, "raw CODE must not be an ELF container")
    elfs = {role: _Elf(data, role, role in MODULES) for role, data in artifacts.items() if role not in RAW}
    entry, link = _host_sites(pins["host"], elfs)
    if paired:
        _code_views(pins, artifacts, elfs)
    expected = dict(schema=CAPTURE_SCHEMA, pins_sha256=pins_sha, mode=pins["mode"],
                    host=_host_record(pins, entry, link), replay=_replay_record(pins) if paired else None)
    _same(capture, expected, "capture")

    events = capture["host"]["events"]
    sends = [e for e in events if e["event"] == "transport.send"]
    returns = [e for e in events if e["event"] == "transport.return"]
    facts = dict(caller=events[0]["caller"], callee=events[0]["callee"], steps=len(sends),
                 wire_len=sends[0]["request"]["wire_len"],
                 doorbell_advanced=returns[-1]["doorbell"] > sends[0]["doorbell"],
                 v2_advanced=returns[-1]["v2_seq"] > sends[0]["v2_seq"])
    return dict(verdict="consistent-recorded-host-and-offline-replay" if paired else "consistent-recorded-host-only",
                host=facts, host_response_joins=len(sends), offline_response_joins=len(sends) if paired else None,
                scope="software observations only; no continuous host/guest run, IRQ delivery or device retirement proved",
                older_summary=_older_comparison(facts))


def verify(capture_bytes, pins_bytes, pins_sha256, artifacts):
    """Check bytes from local inputs; pins_sha256 must be independently trusted."""
    _hex(pins_sha256, "trusted pins SHA-256", 32)
    pins = _document(pins_bytes, "pins")
    _same(_sha(pins_bytes), pins_sha256, "pins file SHA-256")
    _check_pins(pins)
    if pins["mode"] == PAIRED:
        _same(pins["sha256"]["parent_code"], W28_CODE_SHA256, "direct W28 parent SHA-256")
    return _check_records(pins, pins_sha256, _document(capture_bytes, "capture"), artifacts)


def _read(path, limit, role):
    p = Path(path)
    try:
        if not p.is_file():
            _fail(role, "not a local regular file")
        with p.open("rb") as f:
            data = f.read(limit + 1)
    except OSError:
        _fail(role, "could not read the local file")
    if len(data) > limit:
        _fail(role, "local file exceeds the envelope limit")
    return data


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", required=True, help="normalized pre-recorded capture JSON")
    parser.add_argument("--pins", required=True, help="independently reviewed pins JSON")
    parser.add_argument("--pins-sha256", required=True, help="trusted digest of the exact pins file")
    for role in ROLES:
        parser.add_argument("--" + role.replace("_", "-"), required=role in MODULES, help="local " + role + " file")
    args = parser.parse_args(argv)
    try:
        artifacts = {role: _read(getattr(args, role), MAX_ARTIFACT, role)
                     for role in ROLES if getattr(args, role) is not None}
        report = verify(_read(args.capture, MAX_JSON, "capture"), _read(args.pins, MAX_JSON, "pins"),
                        args.pins_sha256, artifacts)
    except Invalid as exc:
        print(f"not verified: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())

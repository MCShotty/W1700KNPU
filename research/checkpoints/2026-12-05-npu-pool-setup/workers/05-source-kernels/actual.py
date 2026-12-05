"""W28 role 05 qualification: native hosted stores, then a separate cold CODE audit."""
from __future__ import annotations

from collections import Counter
import ctypes as c
import hashlib
import json
import os
from pathlib import Path
import random
import re
import struct

import kernels
from kernels import Case, Image, Mismatch, Observation, Store, verify


class EvidenceError(ValueError):
    """A supplied receipt or its binding to CODE did not check out."""


CODE_BASE = 0x84000000
COLD_CHILD_SHA = "7df47b312ca6b9a4eda29e0ee14325d269b01b1a8dcae332c8f82f138bc8181c"
FIXED = 0x3E901B98
RELATIVE = 0x7D4
# Logical gp inferred from the four gp-relative BOOT cells, not a GPR capture.
COLD_GP = 0x3E9013A8
GUARD = b"\xa5\x3f\x61\x97\x53\xc6\x49\xe2"

# (SRAM window, byte offset, width, value or BOOT getter-equality label).
# The labels stay strings in the receipt check; they are not pointer values.
_STORES = {
    "boot": tuple((0, off, 4, val) for off, val in (
        (4, 28), (8, 0), (16, 29), (20, 0), (32, 19), (36, 0), (44, 20), (48, 0))),
    "small_ptr": ((1, 12, 4, "8a"),),
    "small_clear": ((0, 12, 2, 0), (1, 4, 2, 0)),
    "regular_ptr": ((1, 8, 4, "12"),),
    "finish": ((0, 40, 4, "1d"), (0, 28, 2, 0), (1, 24, 2, 0)),
}

# PC and whole byte extent from PAIR.build, not Ghidra's reachable entry size.
_SECTIONS = {
    ".setup_leaf": (2214612172, 66), ".setup_builder": (2214612598, 212),
    ".setup_routes": (2214965248, 952), ".setup_text": (2214966200, 82),
}
_C_EXTENTS = {
    "w28_descriptors": (2214966200, 46), "w28_pointer": (2214966246, 4),
    "w28_clear_small": (2214966250, 14), "w28_finish": (2214966264, 18),
}
# Source patch PC, source rejoin PC, route entry/extent and C symbol.
_PATHS = {
    "stand": (2214612172, 2214612236, 2214965248, 168, "w28_descriptors"),
    "boot": (2214612600, 2214612678, 2214965416, 172, "w28_descriptors"),
    "small_ptr": (2214612682, 2214612686, 2214965588, 152, "w28_pointer"),
    "small_clear": (2214612708, 2214612716, 2214965740, 148, "w28_clear_small"),
    "regular_ptr": (2214612718, 2214612722, 2214965888, 152, "w28_pointer"),
    "finish": (2214612788, 2214612804, 2214966040, 160, "w28_finish"),
}


# Parent stores remain in the native source spans. Pin the BOOT PCs as well as
# checking their bytes; a different store in the same span is not equivalent.
_PARENT_STORE_PCS = {
    "boot": (2214612604, 2214612612, 2214612622, 2214612630, 2214612640,
             2214612648, 2214612664, 2214612674),
    "small_ptr": (2214612682,),
    "small_clear": (2214612708, 2214612712),
    "regular_ptr": (2214612718,),
    "finish": (2214612788, 2214612796, 2214612800),
}


def _cases():
    specs = (
        ("different-cold-1", "cold", 0x3E901380, (0x3E904024, 0x3E906048, 0x3E90806C), "fresh"),
        ("different-cold-2", "cold", 0x3E90301C, (0x80001400, 0x81232884, 0x90204018), "fresh"),
        ("near-u32-end", "cold", 0xFFFFF800, (0xFEDC1020, 0x82345640, 0x80FF00FC), "fresh"),
        ("equal-cold", "cold", 0x10002040, (0x189ABCFC, 0x8299FF24, 0x89ABCDF8), "equal"),
        ("partial-cold", "cold", 0x30103888, (0x33334080, 0x33334080, 0x778899C0), "partial"),
        ("equal-stand", "stand", 0x3E902114, (), "equal"),
        ("fresh-stand", "stand", 0x3E903A80, (), "fresh"),
        ("isolated-ptr", "small_ptr", 0x3E903B40, (0x34561AB8,), "fresh"),
        ("isolated-clear", "small_clear", 0x3E903C04, (), "fresh"),
        ("isolated-regular", "regular_ptr", 0x3E903D00, (0x51522130,), "fresh"),
        ("isolated-finish", "finish", 0x3E903FA0, (0xBCDE800C,), "fresh"),
    )
    for index, (name, mode, gp, values, fill) in enumerate(specs):
        rng = random.Random(0x05B005 + index)
        mem = [bytearray(rng.randbytes(n)) for n in (56, 28)]
        # Nonzero upper-half guard neighbors next to the four SH destinations.
        for win, high_half in ((0, 14), (1, 6), (0, 30), (1, 26)):
            mem[win][high_half:high_half + 2] = bytes(rng.randrange(1, 256) for _ in range(2))
        if fill != "fresh":
            args = dict(zip(("8a", "12", "1d"), values))
            sites = _STORES if mode == "cold" else ("boot",)
            for site in sites:
                for win, off, width, val in _STORES[site]:
                    val = args[val] if isinstance(val, str) else val
                    mem[win][off:off + width] = val.to_bytes(width, "little")
            if fill == "partial":
                mem[0][13] ^= 0x80  # one byte in a fixed cursor
                mem[1][14] ^= 0x40  # one byte in the small pointer
        yield name, Case(mode, gp, values, Image(*map(bytes, mem)))


_SINK = c.CFUNCTYPE(None, c.c_uint32, c.c_uint, c.c_uint32)


def _bind(lib, name, *args):
    try:
        fn = getattr(lib, name)
    except AttributeError as exc:
        raise EvidenceError(f"host library is missing the {name} export") from exc
    fn.restype, fn.argtypes = None, args
    return fn


def _firmware_setter(path):
    """Discover a renamed store hook, without trial calls to unknown exports.

    For an undocumented name, accept only a defined callback-like export that
    is a simple one-pointer slot assignment in the supplied x86-64 host ELF.
    The callback payload itself is still checked against the oracle.
    """
    data = path.read_bytes()
    if data[:6] != b"\x7fELF\x02\x01" or data[18:20] != b"\x3e\x00":
        raise EvidenceError("renamed firmware store hook: expected a Linux x86-64 host ELF")
    shoff, = struct.unpack_from("<Q", data, 40)
    shsize, shnum = struct.unpack_from("<HH", data, 58)
    sh = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shsize) for i in range(shnum)]
    # GNU/Clang leaf setter (optimized or ordinary frame/red-zone spills).
    patterns = (
        rb"\x48\x89\x3d(?P<disp>.{4})\xc3",
        rb"\x55\x48\x89\xe5\x48\x89\x7d\xf8\x48\x8b\x45\xf8\x48\x89\x05(?P<disp>.{4})\x90?[\x5d\xc9]\xc3",
        rb"\x48\x89\x7c\x24\xf8\x48\x8b\x44\x24\xf8\x48\x89\x05(?P<disp>.{4})\x90?\xc3",
    )
    candidates, generic = {}, {}
    for _, kind, _, _, off, size, strings, _, _, stride in sh:
        if kind != 11 or stride != 24:  # SHT_DYNSYM; ELF64_Sym
            continue
        str_off, str_size = sh[strings][4:6]
        names = data[str_off:str_off + str_size]
        for i in range(off, off + size, stride):
            n, info, _, section, pc, nbytes = struct.unpack_from("<IBBHQQ", data, i)
            if info not in (0x12, 0x22) or not 0 < section < len(sh) or not 0 < nbytes <= 32:
                continue
            name, sep, _ = names[n:].partition(b"\0")
            if not sep:
                continue
            lower = name.lower()
            if any(token in lower for token in (b"store", b"write", b"sink", b"hook", b"callback", b"set_cb", b"set_bus")):
                matches = candidates
            elif lower.startswith(b"set_") or lower.endswith(b"_set") or b"install" in lower:
                matches = generic
            else:
                continue
            start = sh[section][4] + pc - sh[section][3]
            body = data[start:start + nbytes]
            prefix = 4 if body.startswith(b"\xf3\x0f\x1e\xfa") else 0  # endbr64
            for pattern in patterns:
                m = re.fullmatch(pattern, body[prefix:], re.DOTALL)
                if m is None:
                    continue
                slot = pc + prefix + m.end("disp") + int.from_bytes(m["disp"], "little", signed=True)
                # SHF_WRITE|SHF_ALLOC in a data section of this very DSO.
                if any(s[2] & 7 == 3 and s[3] <= slot <= s[3] + s[5] - 8 for s in sh):
                    candidates.setdefault(pc, name.decode("ascii"))
    if len(candidates) != 1:
        raise EvidenceError("firmware store bridge has no unique supported callback setter")
    return next(iter(candidates.values()))


class _Hosted:
    def __init__(self, path, *, firmware=False):
        self.lib = c.CDLL(str(path), mode=c.RTLD_LOCAL)
        setter = "w28_host_set_store"  # the baseline's documented store-only ABI
        if firmware and not hasattr(self.lib, setter):
            setter = _firmware_setter(path)
        self.set_sink = _bind(self.lib, setter, _SINK)
        self.descriptors = _bind(self.lib, "w28_descriptors")
        self.pointer = _bind(self.lib, "w28_pointer", c.c_uint32, c.c_uint32)
        self.clear_small = _bind(self.lib, "w28_clear_small", c.c_uint32)
        self.finish = _bind(self.lib, "w28_finish", c.c_uint32, c.c_uint32)

    def observe(self, case):
        bases, steps = kernels._scenario(case)
        # Guest addresses are integer buffer indices only, including the redzones.
        pad = len(GUARD)
        outer = tuple(base - pad for base in bases)
        right_guard = GUARD[::-1]
        memory = [bytearray(GUARD + part + right_guard) for part in case.before]
        if (any(b < 0 or b + len(buf) > 1 << 32 for b, buf in zip(outer, memory))
                or (outer[0] < outer[1] + len(memory[1]) and outer[1] < outer[0] + len(memory[0]))):
            raise ValueError("hosted test SRAM redzones must be disjoint u32 ranges")
        writes, errors, observations = [], [], []

        @_SINK
        def record(address, width, value):
            # Do not raise through ctypes and never dereference a guest pointer.
            if errors:
                return
            if len(writes) >= 8:
                errors.append("excess callback stores")
                return
            writes.append(Store(address, width, value))
            if width not in (1, 2, 4) or address % width or value >= 1 << (8 * width):
                errors.append("invalid callback store shape")
                return
            for base, buf in zip(outer, memory):
                off = address - base
                if 0 <= off <= len(buf) - width:
                    if off < pad or off + width > len(buf) - pad:
                        errors.append("callback store touched a redzone")
                        return
                    buf[off:off + width] = value.to_bytes(width, "little")
                    return
            errors.append("callback store outside the isolated SRAM")

        self.set_sink(record)
        try:
            for site, value in steps:
                writes.clear()
                if site in ("stand", "boot"):
                    self.descriptors()
                elif site == "small_ptr":
                    self.pointer(case.gp + 0x7E0, value)
                elif site == "regular_ptr":
                    self.pointer(case.gp + 0x7DC, value)
                elif site == "small_clear":
                    self.clear_small(case.gp)
                else:
                    self.finish(case.gp, value)
                if errors:
                    raise Mismatch(f"{site}: {errors[0]}")
                if any(part[:pad] != GUARD or part[-pad:] != right_guard for part in memory):
                    raise Mismatch(f"{site}: SRAM redzone changed")
                image = Image(*(bytes(part[pad:-pad]) for part in memory))
                observations.append(Observation(site, tuple(writes), image))
        finally:
            self.set_sink(_SINK())
        return tuple(observations)


def _path(variable):
    return Path(os.environ[variable]).resolve(strict=True)


def _hosted_report():
    proposal, firmware = _path("W28_HOSTED_LIB"), _path("W28_FIRMWARE_LIB")
    if proposal.samefile(firmware):
        raise EvidenceError("the two hosted inputs must be separate library files")
    left, right = _Hosted(proposal), _Hosted(firmware, firmware=True)
    modes, gps = Counter(), set()
    stores = equal_stores = equal_byte_writes = 0
    equal_cases = []
    for name, case in _cases():
        try:
            got, canonical = left.observe(case), right.observe(case)
            report = verify(case, got)
            verify(case, canonical)
            if got != canonical:
                raise Mismatch("the libraries disagree on the trace or after-images")
        except Mismatch as exc:
            raise Mismatch(f"{name}: {exc}") from exc
        modes[case.mode] += 1
        gps.add(case.gp)
        if not report["net_changed_bytes"]:
            equal_cases.append(name)
        for stage in report["stages"]:
            fields = stage["fields"]
            stores += len(fields)
            equal_stores += sum(not f["changed"] for f in fields)
            equal_byte_writes += sum(f["width"] for f in fields) - len(stage["changed_bytes"])
    return dict(libraries=["W28_HOSTED_LIB", "W28_FIRMWARE_LIB"], target_isa_executed=False,
                cases=sum(modes.values()), modes=dict(modes), distinct_gp=len(gps),
                stores_per_library=stores, unchanged_value_stores_per_library=equal_stores,
                equal_store_bytes_per_library=equal_byte_writes, fully_equal_cases=equal_cases,
                guard_bytes_each_edge=len(GUARD), matched_ordered_stores_and_images=True)


def _require(condition, why):
    if not condition:
        raise EvidenceError(why)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _span(code, pc, n):
    off = pc - CODE_BASE
    _require(0 <= off <= len(code) - n and n >= 0, f"CODE extent outside image: {pc:#x}+{n}")
    return code[off:off + n]


def _instructions(code, start, end):
    body = _span(code, start, end - start)
    rows = {}
    i = 0
    while i < len(body):
        half = int.from_bytes(body[i:i + 2], "little")
        size = 2 if half & 3 != 3 else 4
        _require(half & 31 != 31 and i + size <= len(body), f"bad instruction extent at {start + i:#x}")
        rows[start + i] = int.from_bytes(body[i:i + size], "little")
        i += size
    return rows


def _jal(word, pc, rd, target):
    if word & 0x7F != 0x6F or (word >> 7) & 31 != rd:
        return False
    imm = ((word >> 31) << 20) | (((word >> 12) & 255) << 12)
    imm |= (((word >> 20) & 1) << 11) | (((word >> 21) & 1023) << 1)
    if imm & (1 << 20):
        imm -= 1 << 21
    return (pc + imm) & 0xFFFFFFFF == target


def _store_width(word):
    if word & 3 == 3 and word & 0x7F == 0x23:  # SB / SH / SW
        return {0: 1, 1: 2, 2: 4}.get((word >> 12) & 7)
    if word & 0xE003 in (0xC000, 0xC002):  # RV32 C.SW / C.SWSP
        return 4
    return None


def _extent(row):
    return row["pc"], row["bytes"]


def _load_cold():
    root = _path("W28_HERE")
    pair = json.loads((root / "PAIR.json").read_bytes())
    boot = json.loads((root / "BOOT.json").read_bytes())
    parent = _path("W28_PARENT_CODE").read_bytes()
    child = _path("W28_CHILD_CODE").read_bytes()
    if "W28_SELECTED_CODE" in os.environ:
        # The selected image is the shipping comparator, not a cold cohort.
        stock_sha = _sha(_path("W28_SELECTED_CODE").read_bytes())
        _require(stock_sha == pair["loader"]["rows"]["parent"]["copied"],
                 "W28_SELECTED_CODE SHA-256 differs from PAIR.loader.rows.parent.copied")
        _require(stock_sha not in (_sha(parent), _sha(child)),
                 "W28_SELECTED_CODE must differ from the W27 parent and W28 child CODE")
    return pair, boot, parent, child


def _verify_cold(pair, boot, parent, child):
    _require(pair["physical"] is False and boot["physical"] is False and boot["observer_writes"] is False,
             "expected a passive, nonphysical cold capture")
    _require(boot["schema"] == "w28-pool-setup/v1", "unexpected BOOT schema")
    build = pair["build"]
    _require(build["code"] == COLD_CHILD_SHA, "PAIR does not describe the W28 cold child CODE")
    for side, code, pin in (("parent", parent, "parent_code"), ("child", child, "code")):
        pre = boot["cohorts"][side]["pre"]["code"]
        _require((pre["base"], pre["bytes"], pre["sha256"]) == (CODE_BASE, len(code), _sha(code))
                 and pre["sha256"] == build[pin], f"{side}: CODE identity differs from PAIR/BOOT")

    for name, (pc, size) in _SECTIONS.items():
        row = build["sections"][name]
        _require(_extent(row) == (pc, size) and _sha(_span(child, pc, size)) == row["sha256"],
                 f"{name}: PAIR extent or section hash differs")
    c_bodies, c_extents = {}, {}
    for sym, (pc, size) in _C_EXTENTS.items():
        _require(_extent(build["symbols"][sym]) == (pc, size), f"{sym}: unexpected PAIR extent")
        body = _instructions(child, pc, pc + size)
        c_bodies[sym] = {addr: word for addr, word in body.items() if _store_width(word) is not None}
        c_extents[sym] = dict(pc=pc, bytes=size, static_stores=len(c_bodies[sym]))

    observed = boot["phases"]
    _require(observed["parent"]["calls"] == [], "parent cold C calls: expected none")
    calls = observed["child"]["calls"]
    _require(len(calls) == len(_STORES), "child cold C call count differs")
    routes, store_spans = {}, {"parent": {}, "child": {}}
    for phase, (site, join, route, route_bytes, sym) in _PATHS.items():
        route_sym = f"w28_{phase}_route"
        path = build["paths"][phase]
        _require((path["site"], path["join"], path["callee"]) == (site, join, sym)
                 and _extent(build["symbols"][route_sym]) == (route, route_bytes),
                 f"{phase}: unexpected source or route extent")
        word = int.from_bytes(_span(child, site, 4), "little")
        _require(_jal(word, site, 0, route), f"{phase}: child source JAL x0 does not target its PAIR route")
        if phase == "stand":
            continue  # stationary path is present but isn't a cold call
        store_spans["parent"][phase] = _instructions(parent, site, join)
        store_spans["child"][phase] = c_bodies[sym]
        label, symbol, entry, link = calls[len(routes)]
        _require(type(entry) is int and type(link) is int
                 and (label, symbol, entry) == (phase, sym[4:], _C_EXTENTS[sym][0]),
                 f"{phase}: C call phase, symbol, entry or link schema differs")
        route_body = _instructions(child, route, route + route_bytes)
        call_pc = link - 4
        _require(link in route_body and call_pc in route_body and _jal(route_body[call_pc], call_pc, 1, entry),
                 f"{phase}: no matching C call JAL x1 at the recorded return link")
        routes[phase] = dict(site=site, join=join, route_pc=route, route_bytes=route_bytes,
                             callee=sym, entry=entry, call_pc=call_pc, return_link=link)

    bases = FIXED, COLD_GP + RELATIVE
    expected = [(phase, bases[win] + off, size, val) for phase, fields in _STORES.items()
                for win, off, size, val in fields]
    sides = {}
    for side in ("parent", "child"):
        capture = observed[side]
        standalone = capture["standalone"]
        _require(type(standalone) is int and standalone == 0, f"{side}: unexpected cold standalone visits")
        rows = capture["stores"]
        _require(len(rows) == len(expected), f"{side}: cold store count differs")
        pcs = {phase: [] for phase in _STORES}
        for i, (row, want) in enumerate(zip(rows, expected), 1):
            phase, _, width, value = want
            _require(all(type(row[key]) is int for key in ("cell", "width", "pc", "instruction"))
                     and type(row["value"]) is type(value)
                     and (row["phase"], row["cell"], row["width"], row["value"]) == want,
                     f"{side}: cold store #{i} projection differs")
            pc = row["pc"]
            word = store_spans[side][phase].get(pc)
            _require(word is not None and word == row["instruction"] and _store_width(word) == width,
                     f"{side}/{phase}: store #{i} PC/encoded instruction/width differs from CODE")
            pcs[phase].append(pc)
        for phase, addresses in pcs.items():
            want_pcs = _PARENT_STORE_PCS[phase] if side == "parent" else store_spans[side][phase]
            _require(addresses == list(want_pcs), f"{side}/{phase}: ordered store PC coverage differs")
        widths = Counter(row["width"] for row in rows)
        sides[side] = dict(calls=len(capture["calls"]), stores=len(rows), word_stores=widths[4],
                           halfword_stores=widths[2], standalone=standalone,
                           stores_by_phase={k: len(v) for k, v in pcs.items()},
                           store_pcs=pcs)
    return dict(source="supplied PAIR/BOOT checked against supplied CODE", physical=False,
                target_executed_by_check=False, sides=sides, phases=routes, c_extents=c_extents,
                sections={name: dict(pc=pc, bytes=n) for name, (pc, n) in _SECTIONS.items()},
                pointer_equality_labels=["8a", "12", "1d"])


def check():
    """Qualify the supplied inputs; raise on a missing input or a mismatch."""
    cold = _verify_cold(*_load_cold())
    return dict(role="05", hosted=_hosted_report(), cold=cold)

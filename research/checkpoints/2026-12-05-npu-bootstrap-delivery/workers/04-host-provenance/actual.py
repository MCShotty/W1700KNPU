#!/usr/bin/env python3
"""Read-only qualification of W29's recorded AArch64 provider boundary."""

import json
import os
import re
import struct
from pathlib import Path
from typing import NamedTuple

from command_returns import (
    COMMAND, MEMORY, RET_X30, SIDES, CheckError, _array, _bl_target, _need, _same,
    _sha, _uint, measure,
)


SESSION = "airoha_npu_wlan_init_session"
BODIES = (SESSION, MEMORY, COMMAND)
# PROVIDER.json pins the relocated ELF and records the original module digest.
ELF_PIN = "c685325d9ea1eb74803b14f479c36c3176e7553c3361077842f6a87af80a367a"
MODULE_PIN = "b25e74a7abd43348317c1356d74d49fc26919f8a718bbec226470bfc6da20e29"
SETS = ((18, "band0", 17), (32, "txcheck", 16), (8, "pkt", 16),
        (23, "txpkt", 16), (7, "ba", 16), (12, "force", 16))
# Observed x30 at the six helper entries, relative to init_memory.
COMMAND_LINKS = (76, 124, 124, 124, 124, 156)

_EHDR = struct.Struct("<16sHHIQQQIHHHHHH")
_PHDR = struct.Struct("<IIQQQQQQ")
_SHDR = struct.Struct("<IIQQQQIIQQ")
_SYM = struct.Struct("<IBBHQQ")


class _Body(NamedTuple):
    pc: int
    data: bytes

    def word(self, pc, where):
        offset = _uint(pc, where, 4) - self.pc
        _need(0 <= offset <= len(self.data) - 4, where,
              "instruction outside its file-backed function")
        return struct.unpack_from("<I", self.data, offset)[0]


class _Section(NamedTuple):
    name: int
    kind: int
    flags: int
    addr: int
    off: int
    size: int
    link: int
    info: int
    align: int
    entsize: int

    def text(self):
        return self.kind == 1 and self.flags & 6 == 6 and not self.flags & 0x800


class _Elf:
    """Resolve file-backed executable ELF bytes, never run or relocate code.

    Linked addresses come from executable LOADs/sections. If an ET_REL view
    has section-relative function symbols, the symbol locates the file bytes
    and the observed function PC places its section. Such placements must
    agree for symbols sharing a section (one load bias for a linked image).
    """

    def __init__(self, data):
        self.data = data
        where = "W29_PROVIDER_ELF"
        _need(len(data) >= _EHDR.size, where, "truncated ELF header")
        (ident, self.kind, machine, ver, _, phoff, shoff, _, ehsize, phsize,
         phnum, shsize, shnum, _) = _EHDR.unpack_from(data)
        _need(ident[:7] == b"\x7fELF\x02\x01\x01" and machine == 183 and ver == 1
              and self.kind in (1, 2, 3) and ehsize == _EHDR.size,
              where, "expected little-endian ELF64 AArch64")

        def table(fmt, off, size, n):
            if not n:
                _need(off == 0, where, "unsupported extended or empty ELF table")
                return ()
            _need(0 < n < 0xffff and size == fmt.size and off >= ehsize,
                  where, "invalid ELF table dimensions")
            return fmt.iter_unpack(self._slice(off, size * n))

        self.sections = tuple(_Section(*row) for row in table(_SHDR, shoff, shsize, shnum))
        self.maps = []
        for kind, flags, off, va, _, filesz, memsz, _ in table(_PHDR, phoff, phsize, phnum):
            if kind == 1 and flags & 1:  # PF_X PT_LOAD
                _need(filesz <= memsz, where, "invalid executable LOAD size")
                self._map(va, off, filesz)
        for sec in self.sections:
            if sec.text() and (self.kind != 1 or sec.addr != 0):
                self._map(sec.addr, sec.off, sec.size)
        self.symbols = self._symbols()

    def _range(self, off, size):
        _need(0 <= off <= len(self.data) and 0 <= size <= len(self.data) - off,
              "W29_PROVIDER_ELF", "file extent outside ELF")

    def _slice(self, off, size):
        self._range(off, size)
        return self.data[off:off + size]

    def _map(self, va, off, size):
        self._range(off, size)
        _need(va + size <= 1 << 64, "W29_PROVIDER_ELF", "virtual extent wraps")
        if size:
            self.maps.append((va, off, size))

    def _symbols(self):
        wanted = {name.encode("ascii"): name for name in BODIES}
        result = {}
        for sec in self.sections:
            if sec.kind not in (2, 11):  # SHT_SYMTAB / SHT_DYNSYM
                continue
            _need(sec.entsize == _SYM.size and sec.size % _SYM.size == 0
                  and 0 < sec.link < len(self.sections),
                  "W29_PROVIDER_ELF", "bad symbol table")
            strings = self.sections[sec.link]
            _need(strings.kind == 3, "W29_PROVIDER_ELF", "missing symbol strings")
            names = self._slice(strings.off, strings.size)
            for at, info, _, index, value, size in _SYM.iter_unpack(self._slice(sec.off, sec.size)):
                if info & 15 not in (0, 2) or not 0 < index < len(self.sections):
                    continue
                end = names.find(b"\0", at)
                _need(end >= 0, "W29_PROVIDER_ELF", "bad symbol name offset")
                name = wanted.get(names[at:end])
                if name is not None:
                    symbol = index, value, size
                    _need(result.setdefault(name, symbol) == symbol, name,
                          "ambiguous ELF symbol")
        return result

    def body(self, name, pc, size, origins, where):
        _uint(pc, where + ".pc", 4)
        _uint(size, where + ".bytes", 4)
        _need(size > 0 and pc + size <= 1 << 64, where, "invalid function extent")
        offsets = {off + pc - va for va, off, n in self.maps if va <= pc and pc + size <= va + n}
        if name in self.symbols:
            index, value, symbol_size = self.symbols[name]
            sec = self.sections[index]
            relative = value if self.kind == 1 else value - sec.addr
            _need(sec.text() and relative % 4 == 0 and 0 <= relative <= sec.size - size,
                  where, "symbol is not a complete executable function extent")
            self._range(sec.off, sec.size)
            if symbol_size:
                _same(size, symbol_size, where + ".symbol size")
            key, base = (index, pc - relative) if self.kind == 1 else (None, pc - value)
            _need(pc >= relative and origins.setdefault(key, base) == base, where,
                  "inconsistent ELF placement")
            offsets.add(sec.off + relative)
        _need(len(offsets) == 1, where, "no unique file mapping for function")
        offset = offsets.pop()
        _need(offset >= _EHDR.size, where, "function aliases ELF header")
        return _Body(pc, self._slice(offset, size))


class _Return(NamedTuple):
    call: int
    target: int
    ret: int
    link: int
    sp: int
    result: int


def _check_transfer(host, bodies, where):
    call = host["provider_call"]
    pc = call["call_pc"]
    word = bodies[SESSION].word(pc, where + ".call_pc")
    _same(call["call_word"], word, where + ".call_word")
    target = _bl_target(pc, word, where)
    _same(target, bodies[MEMORY].pc, where + ".signed BL target")
    link = pc + 4
    bodies[SESSION].word(link, where + ".resume instruction")
    _same(call["link"], link, where + ".call link")
    sp = _uint(call["sp"], where + ".call SP", 16)
    _need(sp != 0, where, "null stack pointer")

    ret = _array(host["provider_ret"], 5, where + ".provider_ret")
    ret_pc = ret[1]
    _same(bodies[MEMORY].word(ret_pc, where + ".ret_pc"), RET_X30, where + ".RET x30")
    _same(ret, [MEMORY, ret_pc, link, sp, 0], where + ".provider_ret")
    _same(host["caller_resume"], [link, link, sp, ret[4]], where + ".caller_resume")
    return _Return(pc, target, ret_pc, link, sp, ret[4])


def _check_entries(host, bodies, transfer, where):
    entries = _array(host["entries"], 2 + len(SETS), where + ".entries")
    start = _array(entries[0], 4, where + ".session entry")
    _same(start[:2], [SESSION, bodies[SESSION].pc], where + ".session entry")
    _uint(start[2], where + ".incoming x30", 4)
    stack = _uint(start[3], where + ".session SP", 16)
    _same(entries[1], [MEMORY, transfer.target, transfer.link, transfer.sp],
          where + ".provider entry")
    helper = _array(entries[2], 4, where + ".first command entry")
    cmd_sp = _uint(helper[3], where + ".command SP", 16)
    _need(0 < cmd_sp < transfer.sp < stack, where, "not nested call stacks")
    for i, (row, offset) in enumerate(zip(entries[2:], COMMAND_LINKS)):
        link = transfer.target + offset
        bodies[MEMORY].word(link, where + ".command link")
        _same(row, [COMMAND, bodies[COMMAND].pc, link, cmd_sp], where + f".command[{i}]")
    return len(entries) - 2


def _tokens(row, where):
    pair = row["request"], row["reply"]
    for token in pair:
        _need(type(token) is str and re.fullmatch(r"[0-9a-f]{64}", token), where,
              "expected request and reply SHA-256s")
    return pair


def _check_joins(cohort, host, where):
    # Join observations already in DELIVERY. Role 04 has no raw packet input.
    discover, = _array(host["discovery"], 1, where + ".discovery")
    _same(discover["serial"], 1, where + ".discovery serial")
    frames = _array(host["frames"], len(SETS), where + ".frames")
    requests = _array(cohort["requests"], len(SETS), where + ".requests")
    order, joins = [], []
    for serial, ((api, name, header), frame, row) in enumerate(zip(SETS, frames, requests), 2):
        at = f"{where}.SET[{serial}]"
        for key, want in (("api", api), ("serial", serial), ("bytes", 12), ("flags", 7)):
            _same(frame[key], want, at + ".frame." + key)
            _same(row[key], want, at + ".request." + key)
        _same(row["name"], name, at + ".name")
        _same(frame["header"], header, at + ".header")
        pair = _tokens(frame, at)
        _need(_tokens(row, at) == pair, at, "host and guest request/reply digests differ")
        joins.append(pair)
        order.extend((["submit", api, serial], ["reply", api, serial]))
    timeline = cohort["timeline"]
    _need(type(timeline) is list, where, "missing joined timeline")
    observed = []
    for event in timeline:
        _need(type(event) is list and event and type(event[0]) is str, where, "bad timeline row")
        if event[0] in ("submit", "reply"):
            observed.append(event)
    _same(observed, order, where + ".submit/reply timeline")
    return _tokens(discover, where + ".discovery"), joins


def _verify(report, blob):
    _same(report["schema"], "w29-provider/v1", "DELIVERY.schema")
    _same(report["scope"], "normal-only/relocated-provider/checked-RV32/six-SET-replies",
          "DELIVERY.scope")
    for flag in ("fixture_sequence_sent", "observer_writes", "physical"):
        _same(report[flag], False, "DELIVERY." + flag)
    cohorts = report["cohorts"]
    _need(type(cohorts) is dict and cohorts.keys() == set(SIDES), "DELIVERY", "expected both cohorts")
    digest = _sha(blob)
    _same(digest, ELF_PIN, "relocated provider ELF SHA-256")
    elf = _Elf(blob)
    proofs, messages, counts, checked_hosts = {}, {}, {}, {}
    for side in SIDES:
        cohort = cohorts[side]
        host = cohort["host"]
        where = side + ".host"
        _same(host["host_entry"], SESSION, where + ".host_entry")
        _same(host["simulated_kernel_services"], True, where + ".simulated_kernel_services")
        for flag in ("endpoint_entered", "mt76_probe_executed", "outer_probe_returned"):
            _same(host[flag], False, where + "." + flag)
        _same(host["software_delays"], 60, where + ".delay primitives (not retries)")
        _same(host["module_pins"]["airoha_npu.ko"], MODULE_PIN, where + ".original module pin")
        origins, bodies = {}, {}
        for name in BODIES:
            row = host["functions"][name]
            at = where + ".functions." + name
            _same(row["elf"], digest, at + ".elf")
            _same(row["module"], MODULE_PIN, at + ".module")
            body = elf.body(name, row["pc"], row["bytes"], origins, at)
            _same(row["sha256"], _sha(body.data), at + ".body SHA-256")
            bodies[name] = body
        spans = sorted((b.pc, b.pc + len(b.data)) for b in bodies.values())
        _need(all(a[1] <= b[0] for a, b in zip(spans, spans[1:])), where, "overlapping bodies")
        proofs[side] = _check_transfer(host, bodies, where)
        entries = _check_entries(host, bodies, proofs[side], where)
        messages[side] = _check_joins(cohort, host, where)
        counts[side] = {"commands": entries, "joined_sets": len(messages[side][1]),
                        "result": proofs[side].result}
        checked_hosts[side] = host, bodies
    _need(proofs["parent"] == proofs["child"], "cohorts", "provider boundary differs")
    _need(messages["parent"] == messages["child"], "cohorts", "nominal frame digests differ")
    proof = proofs["parent"]
    summary = {"provider_bodies": len(BODIES), "cohorts": counts,
               "bl_target": hex(proof.target), "resume_pc": hex(proof.link),
               "scope": "recorded init_session through init_memory return only; modeled services, "
                        "no outer probe, endpoint or physical delivery"}
    return summary, checked_hosts


def _read(path, limit):
    _need(path.is_file(), path.name, "required local regular file not found")
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    _need(0 < len(raw) <= limit, path.name, "empty or oversized input")
    return raw


def _no_duplicate_members(pairs):
    result = {}
    for key, value in pairs:
        _need(key not in result, "checkpoint JSON", "duplicate JSON member")
        result[key] = value
    return result


def _json(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicate_members)


def check():
    """Read the actual checkpoint reports and relocated ELF without a fallback."""
    here = Path(os.environ["W29_HERE"])
    delivery = _read(here / "DELIVERY.json", 2 << 20)
    provider = _read(here / "PROVIDER.json", 2 << 20)
    completion = _read(here / "HOST_COMPLETION.json", 2 << 20)
    elf = _read(Path(os.environ["W29_PROVIDER_ELF"]), 64 << 20)
    summary, checked_hosts = _verify(_json(delivery), elf)
    evidence = measure(_json(completion), _json(provider), checked_hosts,
                       delivery_sha256=_sha(delivery), provider_sha256=_sha(provider))
    evidence["host_completion_sha256"] = _sha(completion)
    summary["command_returns"] = evidence
    return summary


if __name__ == "__main__":
    print(json.dumps(check(), separators=(",", ":")))

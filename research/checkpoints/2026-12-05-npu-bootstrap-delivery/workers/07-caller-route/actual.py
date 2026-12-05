"""Verify the six nominal software routes against local CODE and captures.

This is a read-only verifier, not an instruction runner or mailbox client.
"""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import struct


_BASE = 0x84000000
_DISPATCH = 0x84044AAE
_BINDING = 0x84044A3A
_TABLE_READ = 0x84044AA4
_REPLY = 0x840447BE
_DIAGNOSTIC = 0x8400FBA0
_TX_STORE = 0x8400E320
_ISLAND = (0x8405C000, 0x8405C800)
_SIDES = ("parent", "child")
_CODE_PINS = (
    "7df47b312ca6b9a4eda29e0ee14325d269b01b1a8dcae332c8f82f138bc8181c",
    "b1db7bdaff2a5ebbee1f2fde60571fc1030878cd58df1eb3d50c1025be177713",
)
_CUTS = ("wrapper", "implementation", "implementation-link", "wrapper-ret", "binding-link")


@dataclass(frozen=True)
class _Wrapper:
    name: str
    api: int
    entry: int
    size: int
    call: int
    setter: int
    width: int


_WRAPPERS = (
    _Wrapper("band0",   18, 0x8400FF88, 20, 0x8400FF90, 0x8400DCC0, 1),
    _Wrapper("txcheck", 32, 0x8400FB84, 48, 0x8400FBA6, 0x8400E30E, 4),
    _Wrapper("pkt",      8, 0x8400FEBE, 18, 0x8400FEC4, 0x8400DBBE, 4),
    _Wrapper("txpkt",   23, 0x8400FB2E, 18, 0x8400FB34, 0x8400E2BC, 4),
    _Wrapper("ba",       7, 0x8400FEAC, 18, 0x8400FEB2, 0x8400DC0E, 4),
    _Wrapper("force",   12, 0x8400FF0C, 20, 0x8400FF14, 0x8400DACE, 1),
)


class EvidenceError(AssertionError):
    """The original observations and/or bytes disagree."""


def _need(predicate, where):
    if not predicate:
        raise EvidenceError(where)


def _digest(data):
    return sha256(data).hexdigest()


def _signed(n, bits):
    return (n ^ (1 << (bits - 1))) - (1 << (bits - 1))


@dataclass(frozen=True)
class _RV32:
    data: bytes
    base: int = _BASE

    def span(self, pc, size):
        pos = pc - self.base
        _need(not pc & 1 and 0 <= pos <= pos + size <= len(self.data), f"CODE range at {pc:#x}")
        return self.data[pos:pos + size]

    def insn(self, pc):
        lo = int.from_bytes(self.span(pc, 2), "little")
        if lo & 3 != 3:
            return lo, 2
        _need(lo & 31 != 31, f"unsupported instruction length at {pc:#x}")
        return int.from_bytes(self.span(pc, 4), "little"), 4

    def walk(self, pc, size):
        end = pc + size
        while pc < end:
            word, n = self.insn(pc)
            _need(pc + n <= end, f"split instruction at {pc:#x}")
            yield pc, word, n
            pc += n


def _jal(pc, word, size):
    if size == 4 and word & 0x7F == 0x6F:
        imm = ((word >> 31) << 20 | ((word >> 12) & 0xFF) << 12
               | ((word >> 20) & 1) << 11 | ((word >> 21) & 0x3FF) << 1)
        return (word >> 7) & 31, (pc + _signed(imm, 21)) & 0xFFFFFFFF
    return None


def _jump(code, pc, rd, target, where):
    word, size = code.insn(pc)
    _need(_jal(pc, word, size) == (rd, target), where)
    return pc + size


def _reader_tail(code, route, reader, continuation, where):
    insns = list(code.walk(*route))
    jumps = [(pc, n, _jal(pc, word, n)) for pc, word, n in insns if n == 4 and word & 0x7F == 0x6F]
    _need(len(jumps) == 2 and jumps[0][2] == (1, reader), f"{where}: reader call")
    call, n, _ = jumps[0]
    tail, _, transfer = jumps[1]
    _need(tail == insns[-1][0] and transfer == (0, continuation), f"{where}: no-link tail")
    return call + n, tail


def _txcheck_transfer(code, call, route, reader, setter, where):
    _need(code.insn(call - 2) == (0x8522, 2), f"{where}: c.mv a0,s0 before call")
    link = _jump(code, call, 1, route[0], f"{where}: wrapper -> route")
    reader_link, tail = _reader_tail(code, route, reader, setter, where)
    return link, reader_link, tail


def _load(code, pc, base_reg, width):
    word, size = code.insn(pc)
    decoded = None
    if size == 2 and word & 0xE003 == 0x4000:  # c.lw
        offset = ((word >> 10) & 7) << 3 | ((word >> 6) & 1) << 2 | ((word >> 5) & 1) << 6
        decoded = 8 + ((word >> 7) & 7), 8 + ((word >> 2) & 7), offset, 4
    elif size == 4 and word & 0x7F == 0x03:  # lw or lbu
        decoded = ((word >> 15) & 31, (word >> 7) & 31,
                   _signed(word >> 20, 12), {2: 4, 4: 1}.get((word >> 12) & 7))
    _need(decoded == (base_reg, 10, 8, width), f"payload load at {pc:#x}")
    return size


def _sp_delta(word, size):
    if size == 4 and word & 0xFFFFF == 0x10113:  # addi sp,sp,imm
        return _signed(word >> 20, 12)
    if size == 2 and word & 0xEF83 == 0x0101:  # c.addi sp,imm
        return _signed(((word >> 12) & 1) << 5 | ((word >> 2) & 31), 6)
    if size == 2 and word & 0xEF83 == 0x6101:  # c.addi16sp
        imm = ((word >> 12) & 1) << 9 | ((word >> 3) & 3) << 7 | ((word >> 5) & 1) << 6
        imm |= ((word >> 2) & 1) << 5 | ((word >> 6) & 1) << 4
        return _signed(imm, 10)
    return 0


def _ret(word, size):
    return (word, size) in ((0x8082, 2), (0x00008067, 4))  # jalr x0,0(ra)


def _section(code, row, pc, size, where):
    _need(row == {"pc": pc, "bytes": size, "sha256": _digest(code.span(pc, size))}, where)


def _symbol(build, name, section):
    row, sec = build["symbols"][name], build["sections"][section]
    pc, size = row["pc"], row["bytes"]
    _need(size > 0 and sec["pc"] <= pc < pc + size <= sec["pc"] + sec["bytes"], name)
    return pc, size


@dataclass(frozen=True)
class _Path:
    setter_link: int
    ret_pc: int
    frame_size: int
    load_pc: int
    reader_link: int | None = None
    tail_pc: int | None = None


def _paths(parent, child, build):
    _need(not any(parent.span(_ISLAND[0], _ISLAND[1] - _ISLAND[0])), "W28 route island not zero")
    sections = build["sections"]
    for sec in (".cb_routes", ".cb_text"):
        pc, size = sections[sec]["pc"], sections[sec]["bytes"]
        _need(_ISLAND[0] <= pc < pc + size <= _ISLAND[1], sec)
        _section(child, sections[sec], pc, size, sec)

    readers = {}
    for width, kind in ((1, "byte"), (4, "word")):
        pc, size = _symbol(build, "w29_read_" + kind, ".cb_text")
        ret_pc = pc + _load(child, pc, 10, width)
        word, n = child.insn(ret_pc)
        _need(_ret(word, n) and ret_pc + n == pc + size, f"{kind} reader: load then ret")
        readers[width] = pc

    paths = {side: {} for side in _SIDES}
    for w in _WRAPPERS:
        tx = w.name == "txcheck"
        sec = ".cb_" + w.name
        before = parent.span(w.entry, w.size)
        after = child.span(w.entry, w.size)
        _need(_digest(before) == build["original"][sec], f"W28 {sec}")
        _section(child, sections[sec], w.entry, w.size, f"W29 {sec}")
        load_pc = w.call - 2 if tx else w.entry
        lo, hi = load_pc - w.entry, (w.call + 4 - w.entry if tx else 4)
        _need(before[:lo] == after[:lo] and before[hi:] == after[hi:], f"{sec}: stationary native bytes")
        load_len = _load(parent, load_pc, 8 if tx else 10, w.width)
        _need(load_len == (2 if w.width == 4 else 4), f"{sec}: original instruction boundary")
        link = _jump(parent, w.call, 1, w.setter, f"{sec}: W28 native setter call")

        epilogue = list(parent.walk(link, w.entry + w.size - link))
        ret_pc, word, n = epilogue[-1]
        frame = sum(_sp_delta(word, size) for _, word, size in epilogue)
        _need(_ret(word, n) and frame == 16, f"{sec}: native stack/return sequence")
        _need(any((word, n) in ((0x4505, 2), (0x00100513, 4)) for _, word, n in epilogue),
              f"{sec}: native handled value")
        route = _symbol(build, "w29_" + w.name + "_route", ".cb_routes")
        reader = readers[w.width]
        if tx:
            diag, n = parent.insn(_DIAGNOSTIC)
            _need(n == 4 and _DIAGNOSTIC + n == load_pc and (diag >> 7) & 31 == 1
                  and (diag & 0x7F == 0x6F or diag & 0x707F == 0x67), "TXcheck diagnostic link")
            child_link, reader_link, tail = _txcheck_transfer(child, w.call, route, reader, w.setter, sec)
        else:
            _jump(child, w.entry, 0, route[0], f"{sec}: entry -> route")
            if load_len == 2:
                delta, n = parent.insn(w.entry + 2)
                _need(n == 2 and _sp_delta(delta, n) == -frame, f"{sec}: displaced stack decrement")
            reader_link, tail = _reader_tail(child, route, reader, w.entry + 4, sec)
            child_link = _jump(child, w.call, 1, w.setter, f"{sec}: W29 native setter call")
        _need(child_link == link and reader_link != link, f"{sec}: wrapper and reader links")
        paths["parent"][w.name] = _Path(link, ret_pc, frame, load_pc)
        paths["child"][w.name] = _Path(child_link, ret_pc, frame, reader, reader_link, tail)
    return paths


def _dispatch(parent, child):
    word, size = parent.insn(_DISPATCH)
    rs1 = (word >> 7) & 31
    _need(size == 2 and word & 0xF07F == 0x9002 and rs1 != 0, "binding dispatch is not c.jalr")
    link = _DISPATCH + size
    _need(child.insn(_DISPATCH) == (word, size) and parent.insn(link) == child.insn(link),
          "W28/W29 dispatch and resume instructions")
    return word, size, link, rs1


def _cuts(row, vectors, path, link, where):
    _need(set(vectors) == set(row["cuts"]) == set(_CUTS), f"{where}: cut labels")
    sp = vectors["wrapper"][2]
    for label in _CUTS:
        words = vectors[label]
        loc = f"{where}/{label}"
        _need(isinstance(words, list) and len(words) == 32
              and all(type(w) is int and 0 <= w < 2**32 for w in words) and words[0] == 0,
              f"{loc}: RV32 GPR vector")
        _need(row["cuts"][label] == {"gpr": _digest(struct.pack("<32I", *words)),
                                     "ra": words[1], "sp": words[2]}, f"{loc}: packed GPR/RA/SP")
        inner = label in ("implementation", "implementation-link")
        _need(words[1:3] == ([path.setter_link, sp - path.frame_size] if inner else [link, sp]),
              f"{loc}: architectural link and stack")
    _need(vectors["wrapper-ret"] == vectors["binding-link"] and vectors["binding-link"][10] == 1,
          f"{where}: no link write and handled a0 at binding resume")
    return sp


def _request(side, w, serial, row, frame, packets, vectors, path, dispatch):
    where = f"{side}/{w.name}"
    word, size, link, rs1 = dispatch
    _need((row["name"], row["api"], row["serial"], row["bytes"], row["flags"]) ==
          (w.name, w.api, serial, 12, 7), f"{where}: nominal request")
    _need(set(packets) == {"provider", "local", "reply"}, f"{where}: packet roles")
    raw = {}
    for key, field in (("provider", "request"), ("local", "snapshot"), ("reply", "reply")):
        text = packets[key]
        _need(isinstance(text, str) and re.fullmatch(r"[0-9a-fA-F]{24}", text), f"{where}: {key} size")
        raw[key] = bytes.fromhex(text)
        _need(_digest(raw[key]) == row[field], f"{where}: {key} hash")
    _need(raw["provider"] == raw["local"], f"{where}: captured local snapshot")
    fields = ("api", "serial", "bytes", "flags", "request", "reply")
    _need(all(frame[key] == row[key] for key in fields), f"{where}: Linux frame correlation")

    sp = _cuts(row, vectors, path, link, where)
    target = vectors["wrapper"][rs1] & ~1
    _need(target == w.entry and row["dispatch"] == dict(pc=_DISPATCH, word=word, size=size,
          target=target, link=link, sp=sp) and row["ret_target"] == link,
          f"{where}: measured dispatch and return target")
    payload = raw["local"][8:8 + w.width]
    _need(row["loads"] == [dict(pc=path.load_pc, offset=8, width=w.width, value_sha256=_digest(payload))]
          and vectors["implementation"][10] == int.from_bytes(payload, "little"),
          f"{where}: payload read and native a0")

    expected = [["binding", _BINDING, 0x84044768], ["table-read", _TABLE_READ, w.entry],
                ["dispatch", _DISPATCH, link], ["wrapper", w.entry, link]]
    tx = w.name == "txcheck"
    if tx:
        expected += [["pre-diagnostic-call", _DIAGNOSTIC, w.call - 2],
                     ["pre-diagnostic-link", w.call - 2, w.call - 2]]
    if path.reader_link is not None:
        expected.append(["C-reader", path.load_pc, path.reader_link])
    expected += [["value-read", path.load_pc, w.width], ["implementation", w.setter, path.setter_link]]
    timeline = [["submit", w.api, serial]]
    if tx:
        stores = [event for event in row["events"] if event[0] == "resident-store"]
        _need(len(stores) == 1 and len(stores[0]) == 3 and stores[0][1] == _TX_STORE
              and re.fullmatch(r"[0-9a-f]{64}", stores[0][2]), f"{where}: native resident-store witness")
        token = stores[0][2]
        expected.append(["resident-store", _TX_STORE, token])
        timeline.append(["store", _TX_STORE, token])
    expected += [["implementation-link", path.setter_link, path.setter_link],
                 ["wrapper-ret", path.ret_pc, link], ["binding-link", link, link, 1],
                 ["reply-store", _REPLY, 4, 7], ["mailbox-return", 7]]
    tags = {event[0] for event in expected} | {"C-reader", "resident-store", "pre-diagnostic-call",
                                              "pre-diagnostic-link"}
    _need([event for event in row["events"] if event[0] in tags] == expected,
          f"{where}: ordered guest PCs, links and reply")
    timeline += [["guest-reply", w.api, _REPLY], ["mailbox-return", w.api, 7]]
    if tx:
        timeline += [["wait", 2214609418, 100], ["builder-read", 2214612758, token]]
    return timeline + [["reply", w.api, serial]]


def _provider_resume(host, where):
    session, memory, retry = ("airoha_npu_wlan_init_session", "airoha_npu_wlan_init_memory",
                              "airoha_npu_wlan_cmd_with_retry")
    entries = host["entries"]
    functions = host["functions"]
    _need(host["host_entry"] == session and [e[0] for e in entries] == [session, memory] + [retry] * 6
          and all(e[1] == functions[e[0]]["pc"] for e in entries), f"{where}: observed host entries")
    _need([r["serial"] for r in host["discovery"]] == [1], f"{where}: discovery before SET serials")
    call = host["provider_call"]
    pc, word, sp = call["call_pc"], call["call_word"], call["sp"]
    start = functions[session]["pc"]
    _need(start <= pc < start + functions[session]["bytes"] and pc % 4 == 0 and word >> 26 == 0x25,
          f"{where}: captured session BL")
    target = pc + 4 * _signed(word & 0x03FFFFFF, 26)
    link = pc + 4
    _need(target == functions[memory]["pc"] and entries[1] == [memory, target, link, sp]
          and call["link"] == link, f"{where}: BL target/link and callee entry")
    name, ret_pc, x30, ret_sp, result = host["provider_ret"]
    _need(name == memory and target <= ret_pc < target + functions[memory]["bytes"]
          and ret_pc % 4 == 0 and [x30, ret_sp, result] == [link, sp, 0]
          and host["caller_resume"] == [link, link, sp, 0], f"{where}: provider return and caller resume")
    _need(host["simulated_kernel_services"] is True and all(host[key] is False for key in
          ("endpoint_entered", "mt76_probe_executed", "outer_probe_returned")), f"{where}: host scope")
    return link


def _private_input(env, expected):
    data = Path(os.environ[env]).read_bytes()
    _need(_digest(data) == expected, f"{env}: capture file SHA-256")
    return json.loads(data)


def check():
    """Check the actual role-07 inputs; disagreement or missing input is an error."""
    here = Path(os.environ["W29_HERE"])
    pair = json.loads((here / "PAIR.json").read_bytes())
    delivery = json.loads((here / "DELIVERY.json").read_bytes())
    build = pair["build"]
    cohorts = delivery["cohorts"]
    _need(delivery["schema"] == "w29-provider/v1" and delivery["source_lock"] == build["source_lock"]
          and all(delivery[key] is False for key in ("physical", "observer_writes", "fixture_sequence_sent")),
          "delivery schema, source lock and software-only scope")
    registers = _private_input("W29_REGISTERS", delivery["register_capture"])
    packets = _private_input("W29_PACKETS", delivery["packet_capture"])
    _need(set(cohorts) == set(registers) == set(packets) == set(_SIDES), "W28/W29 cohorts")

    codes = {}
    for side, env, digest, key in zip(_SIDES, ("W29_PARENT_CODE", "W29_CHILD_CODE"),
                                      _CODE_PINS, ("parent_code", "code")):
        data = Path(os.environ[env]).read_bytes()
        actual = _digest(data)
        _need(actual == digest == build[key] and cohorts[side]["pre"]["code"] ==
              dict(base=_BASE, bytes=len(data), sha256=actual), f"{side}: actual loaded CODE identity")
        codes[side] = _RV32(data)
    _need(cohorts["child"]["pre"]["runtime_data"]["sha256"] ==
          pair["loader"]["rows"]["candidate"]["runtime_data"], "W29 initialized DATA report pairing")
    dispatch = _dispatch(codes["parent"], codes["child"])
    paths = _paths(codes["parent"], codes["child"], build)

    resumes = []
    cuts_checked = 0
    names = {w.name for w in _WRAPPERS}
    for side in _SIDES:
        cohort = cohorts[side]
        _need(cohort["table"] == {name: {"initial": "wrapper", "writes": []} for name in names},
              f"{side}: resident wrapper table observations")
        host = cohort["host"]
        resumes.append(_provider_resume(host, side))
        frames, requests = host["frames"], cohort["requests"]
        _need(len(frames) == len(requests) == len(_WRAPPERS) and set(registers[side]) == set(packets[side]) == names,
              f"{side}: all six request/frame/capture rows")
        timeline = [["store", 2214592662, "zero"], ["builder-read", 2214612746, "zero"]]
        for serial, (w, row, frame) in enumerate(zip(_WRAPPERS, requests, frames), 2):
            vectors = registers[side][w.name]
            timeline += _request(side, w, serial, row, frame, packets[side][w.name], vectors,
                                 paths[side][w.name], dispatch)
            cuts_checked += len(vectors)
        _need(cohort["timeline"] == timeline, f"{side}: guest transport/reply ordering")
    for w in _WRAPPERS:
        _need(registers["parent"][w.name] == registers["child"][w.name], f"{w.name}: W28/W29 native GPR cuts")
        _need(packets["parent"][w.name] == packets["child"][w.name], f"{w.name}: W28/W29 nominal captures")
    _need(resumes[0] == resumes[1], "W28/W29 provider caller resume")

    return {"dispatch": [hex(_DISPATCH), hex(dispatch[2])],
            "setter_links": {w.name: hex(paths["child"][w.name].setter_link) for w in _WRAPPERS},
            "w29_txcheck_tail": hex(paths["child"]["txcheck"].tail_pc),
            "packed_gpr_cuts": cuts_checked, "provider_resume": hex(resumes[0])}


if __name__ == "__main__":
    print(json.dumps(check(), separators=(",", ":")))

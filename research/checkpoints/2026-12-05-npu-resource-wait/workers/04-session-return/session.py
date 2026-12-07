#!/usr/bin/env python3
"""Offline W31 Linux session-return checker. No emulator or request producer.

CLI: inspect the *historical* HOST/PCI/OUTER_BOUNDARY receipts and/or check
existing local pinned .elf/.ko files. Its JSON never promotes history to live
proof. Exit 2 means the public measurement is missing, 1 means invalid input.

Live API: verify_compiled(elf_dir, module_dir), then assess(code, ...). There is
no decoder for an unobserved public-receipt format. The host's read-only trace
adapter supplies Step/Mark/Boundary arguments from actual observations of one
run, leaving facts it cannot observe unset. In particular next_pc is measured
*after retirement* (or at the next pre-instruction hook), never calculated
from the call immediate, the input LR, a breakpoint address, or a result bit.
Neither interface verifies the authenticity of the observer itself.
"""

import argparse
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
from struct import Struct
from types import MappingProxyType
from typing import Mapping


class InvalidEvidence(ValueError):
    pass


class MissingEvidence(ValueError):
    pass


def require(condition, why):
    if not condition:
        raise InvalidEvidence(why)


def present(value, why):
    if value is None:
        raise MissingEvidence(why)
    return value


def field(row, name):
    require(type(row) is dict, f"expected an object for {name}")
    if name not in row:
        raise MissingEvidence(name)
    return row[name]


def expect(row, where, **values):
    for key, expected in values.items():
        value = field(row, key)
        require(type(value) is type(expected) and value == expected, f"{where}: {key}")


def rows(row, name, count):
    value = field(row, name)
    require(type(value) is list and len(value) == count, f"{name}: expected {count} rows")
    return value


ELF_PINS = MappingProxyType({
    "airoha_npu.elf": "c685325d9ea1eb74803b14f479c36c3176e7553c3361077842f6a87af80a367a",
    "mt76-connac-lib.elf": "949ef31dff13b917d0ba08debfdbe3a6a9e5c44d1f7fa4a8340003bb0eac76ba",
    "mt76.elf": "76831816a851f9d75c77025572343e10b1c2b90f364ce1e6b3741ffed7da8b56",
    "mt7996e.elf": "49ee2dd4c107e54a14bb8ae77233fc6af84f67a139f588ff638f8a4d9cae39a6",
})
MODULE_PINS = MappingProxyType({
    "airoha_npu.ko": "b25e74a7abd43348317c1356d74d49fc26919f8a718bbec226470bfc6da20e29",
    "mt76-connac-lib.ko": "d31505522029992b45f9c553f6ad35bc2e61ef1a4f8e180b11ffb32bbb7e9118",
    "mt76.ko": "8a040f3bef89fcfe4863e5b643ff6358895e036d89765be0caca76421b571b62",
    "mt7996e.ko": "257f54d17723c75dd3508550e838f73b12e5459d9c5ef446a8fb0e693b2e525d",
})
PAIR = "cafa11fbd1513f5bb411bd48dacf176e23d6a666716846383ef4c3a76492bdb8"
SOURCE_LOCK = "fcc181b2e143dc356b20aa516f3241e7c1846b90bb40655e498711649dd4d105"
GET = "airoha_npu_get"
CMD = "airoha_npu_wlan_cmd_with_retry"
MEMORY = "airoha_npu_wlan_init_memory"
SESSION = "airoha_npu_wlan_init_session"
ALLOC = "mt76_alloc_device"
MT76 = "mt76_npu_init"
MMIO = "mt7996_mmio_probe"
PCI = "mt7996_pci_probe"


@dataclass(frozen=True)
class Span:
    module: str
    pc: int
    size: int
    digest: str

    def owns_word(self, pc):
        return type(pc) is int and pc % 4 == 0 and self.pc <= pc <= self.pc + self.size - 4


# s4: full symbol extents in the pinned linked Linux image, not RV32 guest PCs.
SPANS = MappingProxyType({
    GET: Span("airoha_npu.ko", 302001668, 312, "d965adf53594a0a8d13322f83a30b13d2bdc7d160c42d2bfa88b794f672e2339"),
    CMD: Span("airoha_npu.ko", 302004008, 168, "f5d5cc68f5d8fb829c5f3d419eaa68d318bcc15cc3864e2f79ef86db622ecfc0"),
    MEMORY: Span("airoha_npu.ko", 302004832, 240, "0afa183055f4372524797a4d2eee79c51842c20065e0f439b308db5ec5d94162"),
    SESSION: Span("airoha_npu.ko", 302005072, 608, "e2b37fa27fe8ff4365776b14b88b0da7641fdc2659b3d80a29ad8baf6b615328"),
    ALLOC: Span("mt76.ko", 285230088, 548, "07464e8dab06a6d981cb0557797e088ffc7848776bc4cf00b34db6764051b241"),
    MT76: Span("mt76.ko", 285274372, 568, "fd639b620dd174052d4348dadbe4b0ab3ad9868bc21765e7670b4b2f1bc999fa"),
    MMIO: Span("mt7996e.ko", 352452432, 416, "f47216c133a1398124ef03d93b8322f35b7387c82b3baca2c8eca59a67e10040"),
    PCI: Span("mt7996e.ko", 352322256, 2364, "1d830db3bbd619d71d23e16ac0953487466682d8ea1eb14579779247913db730"),
})


def elf_name(module):
    return module[:-3] + ".elf"


def check_function_metadata(functions):
    for name, s in SPANS.items():
        expect(field(functions, name), name, pc=s.pc, bytes=s.size, sha256=s.digest,
               module=s.module, elf=ELF_PINS[elf_name(s.module)], module_sha256=MODULE_PINS[s.module])


def check_host(host):
    expect(host, "historical HOST", elf=dict(ELF_PINS), modules=dict(MODULE_PINS),
           pair=PAIR, source_lock=SOURCE_LOCK, physical=False)
    check_function_metadata(field(host, "functions"))


@dataclass(frozen=True)
class Call:
    caller: str
    callee: str
    pc: int
    register: int | None = None

    @property
    def link(self):
        return self.pc + 4

    @property
    def target(self):
        return SPANS[self.callee].pc


# s2/s3 anchors. BLR only defines the register and link statically, not the target.
PUBLIC = Call(MT76, SESSION, 285274600, 1)
INNER = Call(SESSION, MEMORY, 302005468)
LOOKUP = Call(MT76, GET, 285274556)
SET_CALLS = (Call(MEMORY, CMD, 302004904),) + (Call(MEMORY, CMD, 302004952),) * 4 + (Call(MEMORY, CMD, 302004984),)
CALLS = (Call(PCI, MMIO, 352322772), Call(MMIO, ALLOC, 352452484),
         Call(PCI, MT76, 352323688), LOOKUP, PUBLIC, INNER) + SET_CALLS
RET_X30 = 0xd65f03c0


def uint(value, bits):
    return type(value) is int and 0 <= value < (1 << bits)


def bl_target(pc, word):
    require(uint(word, 32) and word >> 26 == 0b100101, "expected AArch64 BL")
    imm = word & ((1 << 26) - 1)
    if imm & (1 << 25):
        imm -= 1 << 26
    return pc + 4 * imm


def check_call_word(call, word):
    span = SPANS[call.caller]
    require(span.owns_word(call.pc) and span.owns_word(call.link), "call/link outside caller")
    if call.register is None:
        require(bl_target(call.pc, word) == call.target, "BL target is not the callee entry")
    else:
        require(uint(word, 32) and word & 0xfffffc1f == 0xd63f0000
                and (word >> 5) & 31 == call.register, "expected BLR of pinned register")


# ELF64 little-endian AArch64, linked virtual addresses; .ko offsets are NOT PCs.
_EH = Struct("<16sHHIQQQIHHHHHH")
_SH = Struct("<IIQQQQIIQQ")
_SY = Struct("<IBBHQQ")


def chunk(raw, offset, size):
    require(0 <= offset <= len(raw) and 0 <= size <= len(raw) - offset, "ELF range outside file")
    return raw[offset:offset + size]


def elf_functions(raw, names):
    """Extract exact STT_FUNC extents from executable sections, not disassembly labels."""
    ident, kind, machine, version, _, _, shoff, _, ehsize, _, _, shsize, shnum, _ = _EH.unpack(chunk(raw, 0, _EH.size))
    require(ident[:7] == b"\x7fELF\x02\x01\x01" and kind in (2, 3) and machine == 183 and version == 1,
            "not a linked ELF64 LE AArch64 image")
    require(ehsize == _EH.size and shsize == _SH.size and shnum > 0 and shoff >= ehsize, "unsupported ELF section table")
    sections = list(_SH.iter_unpack(chunk(raw, shoff, shnum * shsize)))
    tables = [s for s in sections if s[1] == 2]  # SHT_SYMTAB, not SHT_DYNSYM
    require(len(tables) == 1, "expected one ELF .symtab")
    _, _, _, _, off, size, str_index, _, _, entsize = tables[0]
    require(0 < str_index < shnum and entsize == _SY.size and size % entsize == 0, "invalid ELF symbol table")
    strsec = sections[str_index]
    require(strsec[1] == 3, "invalid ELF symbol string table")
    strings = chunk(raw, strsec[4], strsec[5])
    wanted = {name.encode("ascii"): name for name in names}
    result = {}
    for i, info, _, section, pc, length in _SY.iter_unpack(chunk(raw, off, size)):
        if info & 15 != 2 or section == 0:
            continue
        end = strings.find(b"\0", i)
        require(end >= i, "invalid ELF symbol name")
        name = wanted.get(strings[i:end])
        if name is None:
            continue
        require(name not in result and 0 < section < shnum, f"ambiguous/unmapped ELF symbol: {name}")
        _, section_type, flags, base, start, extent, _, _, _, _ = sections[section]
        rel = pc - base
        require(section_type == 1 and flags & 6 == 6 and 0 <= rel <= extent
                and 0 < length <= extent - rel and pc % 4 == 0 and length % 4 == 0,
                f"invalid executable ELF extent: {name}")
        chunk(raw, start, extent)
        result[name] = pc, chunk(raw, start + rel, length)
    require(result.keys() == wanted.values() or set(result) == set(wanted.values()), "pinned function symbol missing")
    return result


@dataclass(frozen=True)
class _Compiled:
    text: Mapping[str, bytes]

    def word(self, name, pc):
        span = SPANS[name]
        require(span.owns_word(pc), f"instruction outside {name}")
        offset = pc - span.pc
        return int.from_bytes(chunk(self.text[name], offset, 4), "little")


def read_file(path):
    try:
        return Path(path).read_bytes()
    except FileNotFoundError:
        raise MissingEvidence(f"local file absent: {Path(path).name}") from None
    except OSError:
        raise InvalidEvidence(f"local file unreadable: {Path(path).name}") from None


def pinned_file(path, digest):
    raw = read_file(path)
    require(sha256(raw).hexdigest() == digest, f"file pin mismatch: {Path(path).name}")
    return raw


def verify_compiled(elf_dir, module_dir):
    """Verify the already available host binaries and their exact symbol bytes.

    Requires the linked addresses described by HOST. Does not relocate modules,
    infer a load bias, or substitute unlinked .ko bytes for executable words.
    """
    text = {}
    for module, module_pin in MODULE_PINS.items():
        pinned_file(Path(module_dir) / module, module_pin)
        elf = elf_name(module)
        raw = pinned_file(Path(elf_dir) / elf, ELF_PINS[elf])
        symbols = [name for name, span in SPANS.items() if span.module == module]
        if not symbols:
            continue
        for name, (pc, data) in elf_functions(raw, symbols).items():
            span = SPANS[name]
            require((pc, len(data), sha256(data).hexdigest()) == (span.pc, span.size, span.digest),
                    f"compiled symbol pin mismatch: {name}")
            text[name] = data
    code = _Compiled(MappingProxyType(text))
    for call in set(CALLS):
        check_call_word(call, code.word(call.caller, call.pc))
    return code


def sha_string(s):
    return type(s) is str and len(s) == 64 and all(c in "0123456789abcdef" for c in s)


def check_w30(pci, outer):
    """Validate only the observed v1 W30 prefix. Nothing here is a W31 witness."""
    expect(pci, "historical PCI", schema="w30-pci/v1", physical=False, pair=PAIR,
           scope="checked-W29-W30/paired-PCI-to-real-init-memory-return/six-normal-SET")
    expect(outer, "historical outer boundary", schema="w30-outer-boundary/v1", physical=False,
           scope="normal-real-PCI/success-fallthrough/stop-before-next-control-call",
           producer=SOURCE_LOCK, primary_returned=False, additional_requests=0)
    events = [["enter", PCI, "companion"], ["enter", PCI, "primary"]]
    events += [["enter", name] for name in (MMIO, ALLOC, MT76, GET)]
    events += [["lookup-ret", GET], ["lookup-resume", MT76], ["enter", SESSION], ["enter", MEMORY]]
    events += [["enter", CMD]] * 6 + [["inner-resume", SESSION]]
    result = {}
    for cohort in ("parent", "child"):
        p = field(field(pci, "cohorts"), cohort)
        o = field(field(outer, "cohorts"), cohort)
        expect(p, cohort, physical=False, companion_returned=True, primary_returned=False, endpoint_entered=False,
               zero_radio_before_pci=True, module_pins=dict(MODULE_PINS), events=events)
        check_function_metadata(field(p, "functions"))
        for entry, call in zip(rows(p, "calls", len(CALLS)), CALLS):
            expect(entry, "historical call", call_pc=call.pc, caller=call.caller, to=call.callee,
                   entry=call.target, link=call.link, kind="BL" if call.register is None else "BLR", target_matches=True)
            check_call_word(call, field(entry, "word"))
        lookup, inner = field(p, "lookup_return"), field(p, "inner_return")
        expect(lookup, "historical lookup", pc=302001824, link=LOOKUP.link, object="published-provider")
        expect(inner, "historical nested return", pc=302005004, link=INNER.link, result=0)
        require(SPANS[GET].owns_word(lookup["pc"]) and SPANS[MEMORY].owns_word(inner["pc"]), "historical return owner")
        expect(rows(p, "discovery", 1)[0], "historical discovery", serial=1)
        for serial, (cmd, frame, call) in enumerate(zip(rows(p, "commands", 6), rows(p, "frames", 6), SET_CALLS), 2):
            expect(cmd, "historical SET return", entry=call.target, link=call.link, resume=call.link,
                   ret=302004172, replied=True, result=0)
            expect(frame, "historical SET frame", serial=serial)
            require(SPANS[CMD].owns_word(cmd["ret"]), "historical SET return owner")
            require(sha_string(field(frame, "request")) and sha_string(field(cmd, "reply"))
                    and cmd["reply"] == field(frame, "reply"), "historical SET reply association")
        expect(rows(o, "indirect", 1)[0], "historical indirect", pc=PUBLIC.pc, link=PUBLIC.link,
               receiver="published-provider", register=1, target=PUBLIC.target, word=3594453024)
        expect(o, "historical outer boundary", success_prefix=[[302005472, 704644086], [302005476, 905968000],
               [302005480, 2853635040], [302005484, 1384120353]])
        next_call = field(o, "next_call")
        expect(next_call, "historical stop before BIND", entered=False, returned=False, operation="BIND",
               pc=302005488, symbol="npu_linux_control_exchange", target=302018896, word=2483031320)
        require(bl_target(next_call["pc"], next_call["word"]) == next_call["target"], "historical BIND target")
        result[cohort] = {"nested_return_reported": True, "six_set_returns_reported": True,
                          "public_return_evidenced": False, "companion_returned": True,
                          "primary_returned": False, "endpoint_entered": False, "physical": False}
    return result


@dataclass(frozen=True)
class Mark:
    """Observer provenance and order, not a correlation invented by the checker.

    invocation identifies the one primary PCI path (including its nested
    calls); generation identifies its actual reset-started guest generation.
    The source trace may supply order by position in a single ordered capture.
    """
    capture: str
    generation: str | int
    invocation: str | int
    order: int


@dataclass(frozen=True)
class Step:
    """A measured retired AArch64 instruction. LR and W0 are sampled at RET.

    Missing observations stay None. A pre-RET hook with no independently
    measured post-step PC is not a recorded retirement.
    """
    at: Mark
    pc: int
    word: int | None
    next_pc: int | None
    x30: int | None = None
    w0: int | None = None


@dataclass(frozen=True)
class Boundary:
    """Read-only scope facts of the *live* capture, not inherited W30 flags.

    stop.order is the last retired instruction at the stop; stop_pc is the
    observed PC before another instruction is executed. set_returns are the
    observed completions of the six ordinary SET callbacks, not digest matches.
    fresh_pci and ordinary_only describe the recorded reset/PCI provenance
    and only requests emitted by the pinned modules in the sanctioned run.
    """
    stop: Mark
    stop_pc: int | None
    set_returns: tuple[Mark, ...] | None = None
    companion_returned: bool | None = None
    primary_returned: bool | None = None
    endpoint_entered: bool | None = None
    physical: bool | None = None
    fresh_pci: bool | None = None
    ordinary_only: bool | None = None


def origin(m):
    def token(x):
        return (type(x) is str and bool(x)) or uint(x, 64)
    require(isinstance(m, Mark) and type(m.capture) is str and bool(m.capture)
            and token(m.generation) and token(m.invocation) and uint(m.order, 64), "invalid observation provenance")
    # Preserve type to avoid conflating numeric and textual IDs.
    return m.capture, m.generation, m.invocation


def check_order(marks):
    if not marks:
        return
    first = origin(marks[0])
    previous = -1
    for m in marks:
        require(origin(m) == first, "mixed capture, reset generation or invocation")
        require(m.order > previous, "observations out of execution order")
        previous = m.order


def observed_instruction(code, name, step):
    static_word = code.word(name, step.pc)
    word = present(step.word, "runtime instruction word missing")
    require(uint(word, 32) and word == static_word, "runtime instruction disagrees with pinned bytes")
    return word


def runtime_call(code, call, step):
    require(type(step.pc) is int and step.pc == call.pc, "wrong runtime call site")
    check_call_word(call, observed_instruction(code, call.caller, step))
    target = present(step.next_pc, "actual callee entry missing")
    require(uint(target, 64) and target == call.target, "wrong observed callee entry")


def runtime_ret(code, call, step):
    """Prove the retired transfer independently of the static caller check."""
    require(observed_instruction(code, call.callee, step) == RET_X30, "expected native RET x30")
    lr = present(step.x30, "runtime RET link register missing")
    require(uint(lr, 64) and lr == call.link, "runtime RET does not restore the caller link")
    resumed = present(step.next_pc, "actual caller resume missing")
    require(uint(resumed, 64) and resumed == call.link and SPANS[call.caller].owns_word(resumed),
            "runtime RET did not resume at the original caller link")
    if step.w0 is None:
        return None  # a verified transfer is not a measured result
    require(type(step.w0) is int and -(1 << 31) <= step.w0 < (1 << 32), "bad W0 result observation")
    return ((step.w0 + (1 << 31)) % (1 << 32)) - (1 << 31)


_SCOPE = dict(companion_returned=True, primary_returned=False, endpoint_entered=False,
              physical=False, fresh_pci=True, ordinary_only=True)


def assess(code=None, *, public_call=None, inner_call=None, inner_ret=None, public_ret=None, boundary=None):
    """One invocation, not pooled cohorts. Claims for W31 start unknown.

    Do not pass W30 metadata, static RET candidates, inferred links/resumes, or
    a separately reset fixture as live facts. Qualifying success requires all
    observations; RET into mt76 can be verified separately from scope/result.
    """
    out = {"assessment": "missing", "static_callers": "missing", "public_call": "missing",
           "nested_return": "missing", "native_public_return": "missing",
           "public_session_success": None, "boundary_observations": dict.fromkeys(_SCOPE)}
    gaps = []
    try:
        if boundary is not None:
            require(isinstance(boundary, Boundary), "invalid boundary observation")
            origin(boundary.stop)
            for name in _SCOPE:
                value = getattr(boundary, name)
                require(value is None or type(value) is bool, f"boundary observation must be boolean: {name}")
                out["boundary_observations"][name] = value
        if code is None:
            raise MissingEvidence("pinned compiled symbols/callers")
        require(isinstance(code, _Compiled), "compiled proof must come from verify_compiled")
        out["static_callers"] = "verified"
        steps = (public_call, inner_call, inner_ret, public_ret)
        require(all(s is None or isinstance(s, Step) for s in steps), "invalid retired step observation")
        marks = [s.at for s in steps if s is not None]
        check_order(marks)
        if boundary is not None and marks:
            require(origin(boundary.stop) == origin(marks[0]), "boundary belongs to another run/invocation")
            require(boundary.stop.order >= marks[-1].order, "observations after capture stop")
        calls_ok = {}
        for name, call, observation in (("public_call", PUBLIC, public_call), ("inner_call", INNER, inner_call)):
            try:
                runtime_call(code, call, present(observation, name))
                calls_ok[name] = True
            except MissingEvidence as exc:
                gaps.append(str(exc))
        if "public_call" in calls_ok:
            out["public_call"] = "verified"
        for status, call, observation, caller in (("nested_return", INNER, inner_ret, "inner_call"),
                                                  ("native_public_return", PUBLIC, public_ret, "public_call")):
            try:
                w0 = runtime_ret(code, call, present(observation, status))
                if caller in calls_ok:
                    out[status] = "verified"
                    out[status + "_observation"] = {"ret_pc": observation.pc, "resume_pc": call.link, "result": w0}
                    if w0 is None:
                        gaps.append(f"{status} result missing")
            except MissingEvidence as exc:
                gaps.append(str(exc))
        if boundary is None:
            gaps.append("live stop and scope observations missing")
        else:
            if any(v is None for v in out["boundary_observations"].values()):
                gaps.append("live scope facts missing")
            sets = boundary.set_returns
            if sets is None:
                gaps.append("same-generation SET completions missing")
            else:
                require(type(sets) is tuple, "SET completions must be ordered observations")
                check_order(list(sets))
                require(all(origin(m) == origin(boundary.stop) and m.order <= boundary.stop.order for m in sets),
                        "SET completion outside capture/reset generation/invocation")
                if inner_call is not None and inner_ret is not None:
                    require(all(inner_call.at.order < m.order < inner_ret.at.order for m in sets),
                            "SET completions not within nested initializer")
            if out["native_public_return"] == "verified" and boundary.stop.order == public_ret.at.order:
                if boundary.stop_pc is None:
                    gaps.append("observed stop PC missing")
                else:
                    require(uint(boundary.stop_pc, 64) and boundary.stop_pc == public_ret.next_pc,
                            "stop PC contradicts observed RET transfer")
            if (any(v is not None and v != _SCOPE[k] for k, v in out["boundary_observations"].items())
                    or sets is not None and len(sets) != 6
                    or out["native_public_return"] == "verified" and boundary.stop.order != public_ret.at.order):
                out["assessment"] = "outside-bounded-scope"
                return out
        if gaps:
            out["missing"] = list(dict.fromkeys(gaps))
        else:
            outer_result = out["native_public_return_observation"]["result"]
            inner_result = out["nested_return_observation"]["result"]
            out["public_session_success"] = outer_result == inner_result == 0
            out["assessment"] = "bounded-modeled-success" if out["public_session_success"] else "bounded-modeled-nonzero"
    except MissingEvidence as exc:
        out["missing"] = [str(exc)]
    except InvalidEvidence as exc:
        out.update(assessment="invalid", reason=str(exc))
    return out


def read_json(path):
    def unique(items):
        result = {}
        for name, value in items:
            require(name not in result, "duplicate JSON member")
            result[name] = value
        return result
    try:
        return json.loads(read_file(path), object_pairs_hook=unique)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise InvalidEvidence("not a JSON receipt") from None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--host", type=Path, help="historical HOST.json")
    parser.add_argument("--pci", type=Path, help="historical PCI.json")
    parser.add_argument("--outer", type=Path, help="historical OUTER_BOUNDARY.json")
    parser.add_argument("--elf-dir", type=Path, help="directory of existing pinned linked images")
    parser.add_argument("--module-dir", type=Path, help="directory of existing pinned modules")
    args = parser.parse_args(argv)
    out = {"historical_w30": "not supplied", "host_metadata": "not supplied", "static_callers": "missing",
           "native_public_return": "missing", "public_session_success": None, "assessment": "missing"}
    try:
        if args.host is not None:
            check_host(read_json(args.host))
            out["host_metadata"] = "matches lock"
        if args.pci is not None or args.outer is not None:
            pci = read_json(present(args.pci, "historical PCI receipt"))
            outer = read_json(present(args.outer, "historical outer-boundary receipt"))
            out["historical_w30"] = check_w30(pci, outer)
        if args.elf_dir is not None or args.module_dir is not None:
            verify_compiled(present(args.elf_dir, "linked ELF directory"), present(args.module_dir, "module directory"))
            out["static_callers"] = "verified"
        raise MissingEvidence("live public BLR, native RET and actual mt76 resume are not CLI inputs")
    except MissingEvidence as exc:
        out["missing"] = str(exc)
        rc = 2
    except InvalidEvidence as exc:
        out.update(assessment="invalid", reason=str(exc))
        rc = 1
    print(json.dumps(out, sort_keys=True))
    return rc


if __name__ == "__main__":
    raise SystemExit(main())

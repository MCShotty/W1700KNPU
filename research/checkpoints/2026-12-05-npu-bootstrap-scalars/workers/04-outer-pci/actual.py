"""Read-only checker for the measured W30 paired PCI prefix.

ELF bytes establish instruction encodings and static identities. PCI.json
supplies the observed entries, continuations and results; it is not a full
retirement trace or a before/after register capture.
"""
from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import re
from struct import Struct


class VerificationError(ValueError):
    """Missing or inconsistent local evidence."""


_PCI = "mt7996_pci_probe"
_MMIO = "mt7996_mmio_probe"
_ALLOC = "mt76_alloc_device"
_MT76 = "mt76_npu_init"
_GET = "airoha_npu_get"
_SESSION = "airoha_npu_wlan_init_session"
_MEMORY = "airoha_npu_wlan_init_memory"
_CMD = "airoha_npu_wlan_cmd_with_retry"
_FILES = {
    "mt7996e.elf": {_PCI, _MMIO},
    "mt76.elf": {_ALLOC, _MT76},
    "airoha_npu.elf": {_GET, _SESSION, _MEMORY, _CMD},
    "mt76-connac-lib.elf": set(),  # pinned image; no named body in HOST.functions
}
_ROUTE = (
    (_PCI, _MMIO, "BL"), (_MMIO, _ALLOC, "BL"), (_PCI, _MT76, "BL"),
    (_MT76, _GET, "BL"), (_MT76, _SESSION, "BLR"), (_SESSION, _MEMORY, "BL"),
) + ((_MEMORY, _CMD, "BL"),) * 6
_SIDES = ("parent", "child")
_SCOPE = "checked-W29-W30/paired-PCI-to-real-init-memory-return/six-normal-SET"
_RET_X30 = 0xD65F03C0
_U64_END = 1 << 64
_EH = Struct("<16sHHIQQQIHHHHHH")
_PH = Struct("<IIQQQQQQ")
_SH = Struct("<IIQQQQIIQQ")
_SYM = Struct("<IBBHQQ")
_WORD = Struct("<I")


def _need(ok, reason):
    if not ok:
        raise VerificationError(reason)


def _object(value, reason, keys=None):
    _need(type(value) is dict and (keys is None or value.keys() == set(keys)), reason)
    return value


def _rows(value, count, reason):
    _need(type(value) is list and len(value) == count and
          all(type(row) is dict for row in value), reason)
    return value


def _eq_int(value, expected):
    return type(value) is int and value == expected


def _digest(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _root(name):
    value = os.environ.get(name)
    _need(bool(value), "missing local mount: " + name)
    return Path(value)


def _read(path):
    try:
        return path.read_bytes()
    except OSError:
        raise VerificationError("cannot read a required local artifact") from None


def _unique(pairs):
    obj = {}
    for key, value in pairs:
        _need(key not in obj, "duplicate receipt key")
        obj[key] = value
    return obj


def _json(path):
    return _json_bytes(_read(path))


def _json_bytes(data):
    try:
        value = json.loads(data, object_pairs_hook=_unique)
    except (UnicodeError, json.JSONDecodeError):
        raise VerificationError("invalid local JSON receipt") from None
    return _object(value, "receipt must be an object")


def _file_range(data, offset, size):
    _need(0 <= offset <= offset + size <= len(data), "out-of-file ELF extent")


def _view(data, offset, size):
    _file_range(data, offset, size)
    return memoryview(data)[offset:offset + size]


@dataclass(frozen=True)
class _Body:
    pc: int
    text: bytes

    def word(self, pc):
        _need(type(pc) is int and pc % 4 == 0 and
              self.pc <= pc <= self.pc + len(self.text) - 4,
              "instruction PC outside its pinned function")
        return _WORD.unpack_from(self.text, pc - self.pc)[0]


class _ELF:
    def __init__(self, data):
        (ident, kind, machine, version, _, phoff, shoff, _, ehsize, phsize,
         phnum, shsize, shnum, _) = _EH.unpack(_view(data, 0, _EH.size))
        _need(ident[:7] == b"\x7fELF\x02\x01\x01" and machine == 183 and
              version == 1 and kind in (1, 2, 3), "not little-endian ELF64 AArch64")
        _need(ehsize == _EH.size and shsize == _SH.size and 0 < shnum < 0xff00
              and shoff >= ehsize, "invalid ELF section table")
        self.data, self.kind = data, kind
        self.sections = tuple(_SH.iter_unpack(_view(data, shoff, shnum * shsize)))
        for _, ty, _, _, off, size, *_ in self.sections:
            if ty not in (0, 8):  # SHT_NULL and SHT_NOBITS do not occupy file bytes
                _file_range(data, off, size)
        _need(any(ty == 1 and flags & 6 == 6 and size
                  for _, ty, flags, _, _, size, *_ in self.sections),
              "ELF has no file-backed executable section")
        self.loads = []
        if phnum:
            _need(phsize == _PH.size and phnum < 0xffff and phoff >= ehsize,
                  "invalid ELF program table")
            for ty, flags, off, va, _, filesz, memsz, _ in _PH.iter_unpack(
                    _view(data, phoff, phnum * phsize)):
                if ty == 1:  # PT_LOAD
                    _file_range(data, off, filesz)
                    _need(filesz <= memsz and va + memsz <= _U64_END,
                          "invalid PT_LOAD mapping")
                    if memsz:
                        self.loads.append((flags, off, va, filesz, memsz))

    def _body(self, section, value, length):
        _, ty, flags, va, off, size, *_ = self.sections[section]
        # ET_REL symbol values are section-relative; the snapshot must still
        # carry the assigned VMA in sh_addr. Never take an ELF base from PCI.
        delta = value if self.kind == 1 else value - va
        pc = va + delta
        _need(ty == 1 and flags & 6 == 6 and pc > 0 and pc % 4 == 0 and
              length > 0 and length % 4 == 0 and pc + length <= _U64_END and
              0 <= delta <= delta + length <= size, "invalid STT_FUNC extent")
        if self.loads:
            matches = [(f, o, v, n) for f, o, v, n, m in self.loads
                       if pc < v + m and v < pc + length]
            _need(len(matches) == 1, "missing or ambiguous function PT_LOAD")
            f, o, v, n = matches[0]
            _need(f & 1 and v <= pc and pc + length <= v + n and
                  off + delta == o + pc - v, "section and executable load disagree")
        return _Body(pc, bytes(_view(self.data, off + delta, length)))

    def functions(self, names):
        wanted = {name.encode("ascii"): name for name in names}
        found = {}
        for _, ty, _, _, off, size, link, _, _, width in self.sections:
            if ty != 2:  # SHT_SYMTAB includes the local defined functions
                continue
            _need(width == _SYM.size and size % width == 0 and
                  0 < link < len(self.sections), "invalid ELF symbol table")
            _, strty, _, _, stroff, strsize, *_ = self.sections[link]
            _need(strty == 3 and strsize > 0, "missing symbol string table")
            strings = bytes(_view(self.data, stroff, strsize))
            _need(strings[:1] == strings[-1:] == b"\0", "invalid symbol string table")
            for index, info, _, section, value, length in _SYM.iter_unpack(
                    _view(self.data, off, size)):
                _need(index < len(strings), "symbol name outside its string table")
                if not section or not wanted:
                    continue
                name = wanted.get(strings[index:strings.index(b"\0", index)])
                if name is not None:
                    _need(name not in found and info & 15 == 2 and
                          section < len(self.sections), "ambiguous or invalid function symbol")
                    found[name] = self._body(section, value, length)
        _need(found.keys() == names, "missing named ELF function")
        return found


def _bodies(root, host):
    files = _object(host.get("elf"), "incorrect HOST ELF pin set", _FILES)
    mods = _object(host.get("modules"), "incorrect HOST module pin set",
                   (Path(name).stem + ".ko" for name in _FILES))
    pins = _object(host.get("functions"), "incorrect HOST function pin set",
                   set().union(*_FILES.values()))
    _need(all(_digest(d) for d in (*files.values(), *mods.values())) and
          len(set(files.values())) == len(_FILES), "invalid HOST image or module pins")
    bodies = {}
    for filename, names in _FILES.items():
        image = _read(root / filename)
        _need(sha256(image).hexdigest() == files[filename], "pinned ELF digest mismatch")
        module = Path(filename).stem + ".ko"
        for name, body in _ELF(image).functions(names).items():
            pin = _object(pins[name], "invalid HOST function pin")
            _need(_eq_int(pin.get("pc"), body.pc) and
                  _eq_int(pin.get("bytes"), len(body.text)) and
                  pin.get("sha256") == sha256(body.text).hexdigest() and
                  pin.get("elf") == files[filename] and pin.get("module") == module and
                  pin.get("module_sha256") == mods[module], "pinned function body mismatch")
            bodies[name] = body
    spans = sorted((b.pc, b.pc + len(b.text)) for b in bodies.values())
    _need(all(end <= start for (_, end), (start, _) in zip(spans, spans[1:])),
          "pinned function addresses overlap")
    return bodies


def _call(row, bodies, caller, callee, kind):
    _need((row.get("caller"), row.get("to"), row.get("kind")) == (caller, callee, kind),
          "wrong caller, callee or call order")
    pc = row.get("call_pc")
    word = bodies[caller].word(pc)
    _need(_eq_int(row.get("word"), word), "recorded call word disagrees with ELF")
    if kind == "BL":
        _need(word & 0xfc000000 == 0x94000000, "call site is not BL imm26")
        imm = word & 0x03ffffff
        if imm & (1 << 25):
            imm -= 1 << 26
        _need(pc + 4 * imm == bodies[callee].pc, "decoded BL does not reach callee entry")
    else:
        _need(word & 0xfffffc1f == 0xd63f0000 and (word >> 5) & 31 < 31,
              "indirect call site is not plain BLR Xn")
        # BLR encodes the register, not its destination. There is no raw Xn
        # sample in PCI.json; entry is the receipt's observed destination.
    _need(row.get("target_matches") is True and _eq_int(row.get("entry"), bodies[callee].pc),
          "witnessed call destination disagrees with pinned callee entry")
    link = pc + 4
    _need(_eq_int(row.get("link"), link), "recorded call link disagrees with PC+4")
    bodies[caller].word(link)  # continuation is inside the caller, not another symbol
    return link


def _boundary(run, session_link):
    """Check only the recorded PCI/return metadata, not the RET encoding."""
    _need(run.get("companion_returned") is True and run.get("primary_returned") is False,
          "expected completed companion and unreturned primary")
    _need(run.get("zero_radio_before_pci") is True and run.get("endpoint_entered") is False
          and run.get("physical") is False, "PCI scope flags disagree")
    # The two entries are to the same symbol, on different invocations. The
    # companion return is reported by the flag, not by a companion-ret event.
    expected = ([['enter', _PCI, 'companion'], ['enter', _PCI, 'primary']] +
                [['enter', name] for name in (_MMIO, _ALLOC, _MT76, _GET)] +
                [['lookup-ret', _GET], ['lookup-resume', _MT76]] +
                [['enter', name] for name in (_SESSION, _MEMORY) + (_CMD,) * 6] +
                [['inner-resume', _SESSION]])
    _need(run.get("events") == expected and run.get("trace") ==
          [event[1] for event in expected if event[0] == 'enter'],
          "PCI entry order or final inner-resume boundary differs")
    ret = _object(run.get("inner_return"), "missing inner return", ("pc", "link", "result"))
    _need(_eq_int(ret.get("result"), 0) and _eq_int(ret.get("link"), session_link),
          "inner result or return to its own session link differs")
    return ret["pc"]


def _lookup(run, bodies, get_link):
    lookup = _object(run.get("lookup_return"), "missing native lookup return")
    _need(bodies[_GET].word(lookup.get("pc")) == _RET_X30 and
          _eq_int(lookup.get("link"), get_link) and lookup.get("object") == "published-provider",
          "provider lookup did not natively return the published object to mt76")
    specs = (("__of_parse_phandle_with_args", "success"),
             ("of_find_device_by_node", "object"), ("device_link_add", "object"))
    service_links = []
    for row, (name, result) in zip(_rows(run.get("services"), 3, "missing modeled services"), specs):
        _need(row.get("service") == name and row.get("result") == result and
              row.get("returned") is True, "unexpected modeled lookup service")
        link = row.get("link")
        bodies[_GET].word(link)  # metadata places its continuation inside get
        service_links.append(link)
    _need(len(set(service_links)) == 3, "modeled lookup continuations were conflated")
    field, = _rows(run.get("platform_field"), 1, "missing provider field access")
    _need(field.get("owner") == _GET and field.get("object") == lookup["object"] and
          _eq_int(field.get("width"), 8), "provider field identity or width differs")
    bodies[_GET].word(field.get("pc"))
    writes = _rows(run.get("radio_object_writes"), 2, "missing primary identity stores")
    for row in writes:
        _need(row.get("owner") == _ALLOC and row.get("identity") == "primary-device" and
              _eq_int(row.get("width"), 8), "unexpected device identity store")
        bodies[_ALLOC].word(row.get("pc"))
    _need(writes[0]["pc"] != writes[1]["pc"], "device identity stores were conflated")


def _commands(run, wire, bodies, links):
    _need(links[1:5] == [links[1]] * 4 and len({links[0], links[1], links[5]}) == 3,
          "expected four middle calls at one shared loop link")
    commands = _rows(run.get("commands"), 6, "missing command visits")
    frames = _rows(run.get("frames"), 6, "missing SET frames")
    discovery, = _rows(run.get("discovery"), 1, "missing separate discovery record")
    _need(_eq_int(discovery.get("serial"), 1) and _digest(discovery.get("request")) and
          _digest(discovery.get("reply")), "invalid discovery metadata")
    setters = ("band0", "txcheck", "pkt", "txpkt", "ba", "force")
    wire = _object(wire, "guest wire receipt does not cover the six SETs", setters)
    for i, (cmd, frame, link, name, api) in enumerate(zip(
            commands, frames, links, setters, (18, 32, 8, 23, 7, 12))):
        _need(_eq_int(cmd.get("entry"), bodies[_CMD].pc) and
              _eq_int(cmd.get("link"), link) and _eq_int(cmd.get("resume"), link) and
              bodies[_CMD].word(cmd.get("ret")) == _RET_X30 and _eq_int(cmd.get("result"), 0),
              "command did not return natively to its own call link with zero")
        sp = cmd.get("sp")  # single recorded sample, not proof of stack restoration
        _need(type(sp) is int and 0 < sp < _U64_END and sp % 16 == 0 and
              _eq_int(cmd.get("delays"), 10) and cmd.get("status") == [7] and
              _eq_int(cmd.get("source_reads"), 0) and cmd.get("replied") is True,
              "command observation differs from the measured normal path")
        _need(all(_eq_int(frame.get(key), value) for key, value in (
            ("serial", i + 2), ("api", api), ("bytes", 12), ("flags", 7),
            ("header", 17 if i == 0 else 16))) and _digest(frame.get("request")) and
            frame.get("reply") == frame["request"] == cmd.get("reply"),
            "SET frame identity or command reply differs")
        _need(wire[name] == {k: frame[k] for k in ("api", "flags", "serial", "request", "reply")},
              "PCI SET metadata disagrees with EFFECTS wire receipt")


def _cohort(run, effects, host, bodies):
    _need(run.get("functions") == host["functions"] and run.get("module_pins") == host["modules"],
          "PCI function identities or module pins differ from HOST")
    calls = _rows(run.get("calls"), len(_ROUTE), "missing or extra measured route calls")
    links = [_call(row, bodies, *edge) for row, edge in zip(calls, _ROUTE)]
    pc = _boundary(run, links[5])
    _need(bodies[_MEMORY].word(pc) == _RET_X30, "inner exit is not a native RET X30")
    _lookup(run, bodies, links[3])
    _commands(run, effects.get("wire"), bodies, links[6:])
    return {
        "direct_calls": sum(row["kind"] == "BL" for row in calls),
        "indirect_calls": sum(row["kind"] == "BLR" for row in calls),
        "commands": len(run["commands"]), "shared_loop_link_visits": 4,
        "companion_returned": run["companion_returned"], "primary_returned": run["primary_returned"],
        "inner_return_result": run["inner_return"]["result"], "inner_resumed_in": _SESSION,
    }


def _prior_receipts(root, pci, effects):
    host_prev, guest_prev = pci.get("previous"), pci.get("guest_previous")
    _need(_digest(host_prev) and _digest(guest_prev) and host_prev != guest_prev and
          guest_prev == effects.get("previous"), "W29 receipt links disagree")
    # The links are digests, not paths. Resolve them in the assigned W29
    # checkpoint's JSON receipts without reserializing any JSON.
    missing = {host_prev, guest_prev}
    try:
        for path in sorted(root.glob("*.json")):
            if path.is_file():
                missing.discard(sha256(_read(path)).hexdigest())
                if not missing:
                    break
    except OSError:
        raise VerificationError("cannot enumerate local W29 receipts") from None
    _need(not missing, "missing byte-identical W29 host/guest receipts")


def check() -> dict:
    """Validate the assigned local evidence; return only non-sensitive coverage."""
    here = _root("W30_HERE")
    pair = sha256(_read(here / "PAIR.json")).hexdigest()
    host = _json(here / "HOST.json")
    pci_bytes, effects_bytes = (_read(here / name) for name in ("PCI.json", "EFFECTS.json"))
    pci, effects = _json_bytes(pci_bytes), _json_bytes(effects_bytes)
    _need(all(row.get("pair") == pair and row.get("physical") is False
              for row in (host, pci, effects)), "unpaired or physical report")
    for row, schema in ((pci, "w30-pci/v1"), (effects, "w30-effects/v1")):
        _need(row.get("schema") == schema and row.get("scope") == _SCOPE,
              "wrong measured report schema or scope")
    _prior_receipts(_root("W29_HERE"), pci, effects)
    bodies = _bodies(_root("W30_HOST_ELFS"), host)
    runs = _object(pci.get("cohorts"), "missing PCI cohorts", _SIDES)
    guests = _object(effects.get("cohorts"), "missing EFFECTS cohorts", _SIDES)
    cohorts = {}
    for side in _SIDES:
        cohorts[side] = _cohort(_object(runs[side], "invalid PCI cohort"),
                                _object(guests[side], "invalid EFFECTS cohort"), host, bodies)
    for field in ("calls", "lookup_return", "inner_return", "frames", "discovery"):
        _need(runs["parent"][field] == runs["child"][field], "paired PCI metadata differs")
    # Extend the measured route without counting the stopped-before BL as a call.
    from fallthrough import verify

    outer = verify(_json(here / "OUTER_BOUNDARY.json"), host=host, pci=pci,
                   pci_bytes=pci_bytes, effects_bytes=effects_bytes,
                   provider_image=_read(_root("W30_HOST_ELFS") / "airoha_npu.elf"),
                   mt76=bodies[_MT76])
    return {"verified_elfs": len(_FILES), "verified_bodies": len(bodies),
            "cohorts": cohorts, "physical": False, "outer_boundary": outer}

"""Read-only validator for the two measured W30 PCI prefixes (SCOPE.md).

The ELF check identifies native instruction sites, not execution by itself.
Execution, freshness, object roles and model outcomes come from PCI.json. This
is not an adapter to provenance.Capture: the PCI receipt does not contain the
invocation IDs, raw object pointers or loss-accounted watches of that schema.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import struct
from typing import NamedTuple


class EvidenceError(ValueError):
    """Missing, malformed or inconsistent local evidence."""


_SCOPE = "checked-W29-W30/paired-PCI-to-real-init-memory-return/six-normal-SET"
_OUTER_SCOPE = "normal-real-PCI/success-fallthrough/stop-before-next-control-call"
_PREDECESSORS = (("previous", "PROVIDER.json"), ("guest_previous", "DELIVERY.json"))
_SIDES = ("parent", "child")
_PCI = "mt7996_pci_probe"
_MMIO = "mt7996_mmio_probe"
_ALLOC = "mt76_alloc_device"
_MT76 = "mt76_npu_init"
_LOOKUP = "airoha_npu_get"
_SESSION = "airoha_npu_wlan_init_session"
_MEMORY = "airoha_npu_wlan_init_memory"
_CMD = "airoha_npu_wlan_cmd_with_retry"
_CONTROL = "npu_linux_control_exchange"
_OWNERS = {_PCI: "mt7996e", _MMIO: "mt7996e", _ALLOC: "mt76", _MT76: "mt76",
           _LOOKUP: "airoha_npu", _SESSION: "airoha_npu", _MEMORY: "airoha_npu",
           _CMD: "airoha_npu"}
_MODULES = ("airoha_npu", "mt76", "mt76-connac-lib", "mt7996e")

# Recorded site offsets in s3, checked against independently resolved symbols.
_EDGES = ((_PCI, _MMIO, "BL", 516), (_MMIO, _ALLOC, "BL", 52),
          (_PCI, _MT76, "BL", 1432), (_MT76, _LOOKUP, "BL", 184),
          (_MT76, _SESSION, "BLR", 228), (_SESSION, _MEMORY, "BL", 396)) + tuple(
              (_MEMORY, _CMD, "BL", n) for n in (72, 120, 120, 120, 120, 152))
_SERVICES = (("__of_parse_phandle_with_args", "success", 52),
             ("of_find_device_by_node", "object", 72),
             ("device_link_add", "object", 132))
_APIS = (18, 32, 8, 23, 7, 12)
_SHA = re.compile(r"[0-9a-f]{64}")
_EHDR = struct.Struct("<16sHHIQQQIHHHHHH")
_SHDR = struct.Struct("<IIQQQQIIQQ")
_SYM = struct.Struct("<IBBHQQ")
_WORD = struct.Struct("<I")


def _need(condition, message):
    if not condition:
        raise EvidenceError(message)


def _keys(value, names, message):
    _need(type(value) is dict and value.keys() == set(names.split()), message)


def _same_int(value, expected):
    return type(value) is int and value == expected


def _is_address(value, alignment=4):
    return type(value) is int and 0 < value < 1 << 64 and value % alignment == 0


def _is_digest(value):
    return type(value) is str and _SHA.fullmatch(value) is not None


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _directory(key):
    value = os.environ.get(key)
    _need(bool(value), f"missing local input directory: {key}")
    return Path(value)


def _read(path):
    try:
        return path.read_bytes()
    except OSError:
        raise EvidenceError(f"missing or unreadable local input: {path.name}") from None


def _unique(pairs):
    result = {}
    for key, value in pairs:
        _need(key not in result, "duplicate JSON field in local receipt")
        result[key] = value
    return result


def _bad_constant(_):
    raise EvidenceError("non-JSON numeric constant in local receipt")


def _json(raw):
    try:
        return json.loads(raw, object_pairs_hook=_unique, parse_constant=_bad_constant)
    except (UnicodeError, json.JSONDecodeError):
        raise EvidenceError("malformed local JSON receipt") from None


class _Text(NamedTuple):
    pc: int
    data: bytes

    def word(self, pc):
        _need(_is_address(pc) and self.pc <= pc <= self.pc + len(self.data) - 4,
              "instruction PC outside pinned function extent")
        return _WORD.unpack_from(self.data, pc - self.pc)[0]


class _Section(NamedTuple):
    name: int
    kind: int
    flags: int
    address: int
    offset: int
    size: int
    link: int
    info: int
    alignment: int
    entsize: int


def _elf_symbols(raw, names):
    """Read defined STT_FUNC extents from pinned, relocated ELF64 AArch64."""
    _need(len(raw) >= _EHDR.size, "truncated ELF header")
    ident, kind, machine, version, _, _, shoff, _, ehsize, _, _, shsize, count, _ = (
        _EHDR.unpack_from(raw))
    _need(ident[:7] == b"\x7fELF\x02\x01\x01" and machine == 183 and version == 1
          and kind in (1, 2, 3) and ehsize == _EHDR.size and shsize == _SHDR.size
          and ehsize <= shoff <= len(raw) - shsize, "wrong ELF format")
    if not count:
        count = _SHDR.unpack_from(raw, shoff)[5]  # extended section count
    _need(0 < count <= (len(raw) - shoff) // shsize, "invalid ELF section table")
    sections = [_Section(*_SHDR.unpack_from(raw, shoff + i * shsize)) for i in range(count)]

    def section_bytes(section):
        _need(section.kind != 8 and section.offset + section.size <= len(raw),
              "ELF section has no bounded file backing")
        return raw[section.offset:section.offset + section.size]

    wanted = {name.encode("ascii"): name for name in names}
    locations = {}
    symtabs = [s for s in sections if s.kind == 2] or [s for s in sections if s.kind == 11]
    for table in symtabs if wanted else ():
        _need(0 < table.link < count and sections[table.link].kind == 3
              and table.entsize == _SYM.size and table.size % _SYM.size == 0,
              "invalid ELF symbol table")
        strings = section_bytes(sections[table.link])
        for name_off, info, _, shndx, value, size in _SYM.iter_unpack(section_bytes(table)):
            if info & 15 != 2 or shndx == 0:
                continue
            end = strings.find(b"\0", name_off)
            _need(end >= 0, "invalid ELF symbol name")
            name = wanted.get(strings[name_off:end])
            if name is None:
                continue
            _need(0 < shndx < count, "function has no defining section")
            section = sections[shndx]
            _need(section.kind == 1 and section.flags & 6 == 6 and size >= 4 and size % 4 == 0,
                  "function is not bounded executable text")
            # ET_REL usually keeps a section-relative st_value. Accept an already
            # materialized VA only if the defining section makes it unambiguous.
            offsets = {value - section.address}
            if kind == 1:
                offsets.add(value)
            offsets = {off for off in offsets if 0 <= off <= section.size - size}
            _need(len(offsets) == 1, "function address does not resolve uniquely in ELF")
            off = offsets.pop()
            pc = section.address + off
            _need(_is_address(pc) and pc + size <= 1 << 64, "invalid function PC range")
            location = (shndx, off, size)
            _need(name not in locations or locations[name] == location, "ambiguous ELF function")
            locations[name] = location
    _need(locations.keys() == names, "missing pinned ELF function symbols")
    result = {}
    for name, (index, off, size) in locations.items():
        section = sections[index]
        data = section_bytes(section)
        result[name] = _Text(section.address + off, data[off:off + size])
    return result


def _bind_images(host, root):
    _keys(host, "elf functions modules pair physical source_lock", "wrong HOST manifest fields")
    _keys(host["elf"], " ".join(m + ".elf" for m in _MODULES), "missing relocated ELF pins")
    _keys(host["modules"], " ".join(m + ".ko" for m in _MODULES), "missing module pins")
    _keys(host["functions"], " ".join(_OWNERS), "missing function pins")
    for mapping in (host["elf"], host["modules"]):
        _need(all(map(_is_digest, mapping.values())) and len(set(mapping.values())) == len(_MODULES),
              "invalid or duplicate module pin")
    _need(host["physical"] is False and _is_digest(host["source_lock"]), "wrong host manifest scope")
    functions = {}
    control_pc = None
    for module in _MODULES:
        filename = module + ".elf"
        raw = _read(root / filename)
        elf_hash = _sha(raw)
        _need(elf_hash == host["elf"][filename], "relocated ELF digest mismatch")
        names = {name for name, owner in _OWNERS.items() if owner == module}
        # The next call's target is only a static anchor in the pinned ELF;
        # it is not one of the HOST/PCI function pins or an observed entry.
        extra = {_CONTROL} if module == _OWNERS[_SESSION] else set()
        texts = _elf_symbols(raw, names | extra)
        if extra:
            control_pc = texts[_CONTROL].pc
        for name in names:
            text = texts[name]
            pin = host["functions"][name]
            _keys(pin, "bytes elf module module_sha256 pc sha256", "wrong function pin fields")
            ko = module + ".ko"
            _need(pin["elf"] == elf_hash and pin["module"] == ko
                  and pin["module_sha256"] == host["modules"][ko]
                  and _same_int(pin["pc"], text.pc) and _same_int(pin["bytes"], len(text.data))
                  and pin["sha256"] == _sha(text.data), "ELF symbol address, extent, owner or text mismatch")
            functions[name] = text
    return functions, control_pc


def _branch_kind(word):
    if word & 0xFC000000 == 0x94000000:
        return "BL"
    if word & 0xFFFFFC1F == 0xD63F0000:
        return "BLR"
    return None


def _bl_target(pc, word):
    _need(_branch_kind(word) == "BL", "instruction is not a native direct BL")
    imm = word & 0x03FFFFFF
    disp = imm - (1 << 26) if imm & (1 << 25) else imm
    return pc + 4 * disp


def _check_calls(calls, functions):
    _need(type(calls) is list and len(calls) == len(_EDGES), "wrong native call count")
    for row, (caller, to, kind, offset) in zip(calls, _EDGES):
        _keys(row, "caller to kind call_pc word entry link target_matches", "wrong call fields")
        source = functions[caller]
        call_pc = row["call_pc"]
        _need(row["caller"] == caller and row["to"] == to and row["kind"] == kind
              and _same_int(call_pc, source.pc + offset)
              and _same_int(row["entry"], functions[to].pc)
              and _same_int(row["link"], call_pc + 4) and row["target_matches"] is True,
              "wrong native call site, entry or link")
        word = source.word(call_pc)
        source.word(row["link"])
        _need(_same_int(row["word"], word) and _branch_kind(word) == kind,
              "recorded call does not match pinned instruction")
        if kind == "BL":
            _need(_bl_target(call_pc, word) == row["entry"], "direct BL reaches a different PC")
        # BLR encodes a register, not a target. Its entry PC is dynamic receipt data.


def _access64(word, *, load):
    """Check a GPR memory access of eight bytes (per lane for a pair)."""
    op = 0x00400000 if load else 0
    if word & 31 != 31:
        if word & 0xFFC00000 == (0xF9000000 | op):  # unsigned immediate
            return True
        if word & 0xFFE00C00 in tuple(op | form for form in (
                0xF8000000, 0xF8000400, 0xF8000C00, 0xF8200800)):
            return True  # unscaled, post/pre-indexed, register offset
    return ((word & 31 != 31 or (word >> 10) & 31 != 31)
            and word & 0xFFC00000 in tuple(op | form for form in (
                0xA8000000, 0xA8800000, 0xA9000000, 0xA9800000)))


def _ret(text, pc, offset):
    _need(_same_int(pc, text.pc + offset) and text.word(pc) == 0xD65F03C0,
          "recorded return is not the pinned native RET X30")


def _check_lookup_handoff(field, returned, lookup_link):
    """Check the receipt's object-role and return-link relation, not raw pointers."""
    _need(field["object"] == returned["object"] == "published-provider",
          "lookup did not return the provider reported by the drvdata read")
    _need(_same_int(returned["link"], lookup_link), "lookup did not return to its call link")


def _check_lookup(cohort, functions):
    writes = cohort["radio_object_writes"]
    alloc = functions[_ALLOC]
    _need(type(writes) is list and len(writes) == 2, "need two radio object writes")
    for row, offset in zip(writes, (112, 116)):
        _keys(row, "owner pc width identity", "wrong radio write fields")
        _need(row["owner"] == _ALLOC and row["identity"] == "primary-device"
              and _same_int(row["width"], 8) and _same_int(row["pc"], alloc.pc + offset)
              and _access64(alloc.word(row["pc"]), load=False), "wrong native primary-device write")

    lookup = functions[_LOOKUP]
    services = cohort["services"]
    _need(type(services) is list and len(services) == len(_SERVICES), "need three modeled lookup returns")
    for service, (name, result, offset) in zip(services, _SERVICES):
        _keys(service, "service result link returned", "wrong lookup service fields")
        link = service["link"]
        _need(service["service"] == name and service["result"] == result
              and service["returned"] is True and _same_int(link, lookup.pc + offset),
              "wrong modeled lookup service, result or continuation")
        lookup.word(link)
        _need(_branch_kind(lookup.word(link - 4)) is not None, "service link not after a native call in lookup")

    fields = cohort["platform_field"]
    _need(type(fields) is list and len(fields) == 1, "need one measured drvdata read")
    field = fields[0]
    _keys(field, "owner pc width object", "wrong drvdata fields")
    _need(field["owner"] == _LOOKUP and _same_int(field["width"], 8)
          and _same_int(field["pc"], lookup.pc + 108)
          and _access64(lookup.word(field["pc"]), load=True), "wrong native drvdata read")
    returned = cohort["lookup_return"]
    _keys(returned, "pc link object", "wrong lookup return fields")
    _ret(lookup, returned["pc"], 156)
    _check_lookup_handoff(field, returned, cohort["calls"][3]["link"])


def _check_inner(cohort, functions):
    """Keep the measured stopping point distinct from an outer PCI return."""
    commands, frames = cohort["commands"], cohort["frames"]
    _need(type(commands) is list and type(frames) is list and len(commands) == len(frames) == len(_APIS),
          "wrong number of normal SET commands/frames")
    for index, (command, frame, call, api) in enumerate(zip(commands, frames, cohort["calls"][6:], _APIS)):
        _keys(command, "entry link sp delays status source_reads replied reply ret result resume",
              "wrong native command receipt fields")
        _keys(frame, "api bytes flags header host_service_link reply request serial", "wrong frame fields")
        _need(_same_int(command["entry"], call["entry"]) and _same_int(command["link"], call["link"])
              and _same_int(command["resume"], call["link"]) and _same_int(command["result"], 0)
              and _is_address(command["sp"], 16) and command["replied"] is True
              and _same_int(command["delays"], 10) and _same_int(command["source_reads"], 0)
              and type(command["status"]) is list and len(command["status"]) == 1
              and _same_int(command["status"][0], 7) and _is_digest(command["reply"]),
              "wrong replied command, return state or post-bus read bounds")
        _ret(functions[_CMD], command["ret"], 164)
        _need(_same_int(frame["api"], api) and _same_int(frame["bytes"], 12)
              and _same_int(frame["flags"], 7) and _same_int(frame["header"], 17 if index == 0 else 16)
              and _same_int(frame["serial"], index + 2) and _is_address(frame["host_service_link"])
              and frame["request"] == frame["reply"] == command["reply"],
              "SET frame metadata does not match replied command")
    discovery = cohort["discovery"]
    _need(type(discovery) is list and len(discovery) == 1, "missing discovery receipt")
    _keys(discovery[0], "serial request reply", "wrong discovery fields")
    _need(_same_int(discovery[0]["serial"], 1) and all(_is_digest(discovery[0][k]) for k in ("request", "reply")),
          "wrong discovery metadata")
    inner = cohort["inner_return"]
    _keys(inner, "pc link result", "wrong inner return fields")
    _ret(functions[_MEMORY], inner["pc"], 172)
    _need(_same_int(inner["link"], cohort["calls"][5]["link"]) and _same_int(inner["result"], 0),
          "init_memory did not return to its recorded session continuation")


def _check_cohort(cohort, host, functions):
    _keys(cohort, "calls commands companion_returned discovery endpoint_entered events frames functions "
                  "inner_return lookup_return module_pins physical platform_field primary_returned "
                  "radio_object_writes services trace zero_radio_before_pci", "wrong measured PCI cohort fields")
    _need(cohort["functions"] == host["functions"] and cohort["module_pins"] == host["modules"],
          "PCI cohort not bound to HOST pins")
    _need(all(type(pin[k]) is int for pin in cohort["functions"].values() for k in ("pc", "bytes")),
          "non-integer PCI function bounds")
    _need(cohort["zero_radio_before_pci"] is True and cohort["companion_returned"] is True
          and all(cohort[k] is False for k in ("primary_returned", "endpoint_entered", "physical")),
          "wrong PCI starting state or measurement boundary")
    entries = [["enter", to] for _, to, _, _ in _EDGES]
    events = [["enter", _PCI, "companion"], ["enter", _PCI, "primary"]] + entries[:4] + [
        ["lookup-ret", _LOOKUP], ["lookup-resume", _MT76]] + entries[4:] + [["inner-resume", _SESSION]]
    _need(cohort["events"] == events and cohort["trace"] == [e[1] for e in events if e[0] == "enter"],
          "wrong ordered PCI/native entry and resume events")
    _check_calls(cohort["calls"], functions)
    _check_lookup(cohort, functions)
    _check_inner(cohort, functions)
    return {"native_calls": len(cohort["calls"]), "native_primary_device_writes": 2,
            "native_drvdata_reads": 1, "native_lookup_return_and_resume": True,
            "modeled_lookup_services": [name for name, _, _ in _SERVICES],
            "normal_set_returns": len(cohort["commands"]), "native_init_memory_return_and_resume": True,
            "companion_returned": True, "primary_returned": False, "endpoint_entry_reported": False}


def _check_predecessors(pci, earlier):
    """Bind each PCI predecessor pin to the raw bytes at its named W29 path."""
    for key, filename in _PREDECESSORS:
        pin = pci.get(key)
        _need(_is_digest(pin) and pin == _sha(_read(earlier / filename)),
              f"PCI.{key} does not pin W29/{filename}")
    _need(pci["previous"] != pci["guest_previous"], "W29 predecessor roles must pin distinct receipts")
    return dict(_PREDECESSORS)


def _check_outer_cohort(observed, pci, functions, control_pc):
    """Corroborate slot and stop observations against an already checked PCI cohort."""
    _keys(observed, "indirect next_call slot_initial slot_reads slot_writes success_prefix",
          "wrong OUTER_BOUNDARY cohort fields")
    _need(observed["slot_initial"] == "provider-session" and observed["slot_writes"] == [],
          "session slot not reported preinstalled and unwritten in the observed window")
    reads, indirect = observed["slot_reads"], observed["indirect"]
    _need(type(reads) is list and len(reads) == 1, "need exactly one session slot read")
    _need(type(indirect) is list and len(indirect) == 1, "need exactly one observed indirect call")
    read, dispatch = reads[0], indirect[0]
    _keys(read, "object pc width", "wrong slot read fields")
    _keys(dispatch, "link pc receiver register target word", "wrong indirect call fields")
    mt76 = functions[_MT76]
    call = pci["calls"][4]  # the checked mt76_npu_init -> init_session edge
    _need(read["object"] == observed["slot_initial"] and _same_int(read["width"], 8)
          and _same_int(read["pc"], call["call_pc"] - 8)
          and _access64(mt76.word(read["pc"]), load=True), "wrong native 8-byte operation-table slot fetch")
    _need(_same_int(dispatch["pc"], call["call_pc"]) and _same_int(dispatch["link"], call["link"])
          and _same_int(dispatch["word"], call["word"]) and _same_int(dispatch["target"], call["entry"])
          and ["enter", _SESSION] in pci["events"], "indirect call disagrees with observed PCI session entry")
    word = mt76.word(dispatch["pc"])
    register = (word >> 5) & 31
    _need(_branch_kind(word) == "BLR" and register == 1 and _same_int(dispatch["register"], register),
          "session dispatch does not use the native BLR X1 operand")
    # ELF supplies the operand and native fetch site; receiver/target identity
    # and the absence of slot writes are reported observations, not static proofs.
    _need(dispatch["receiver"] == pci["lookup_return"]["object"]
          == pci["platform_field"][0]["object"] == "published-provider",
          "session receiver does not match the provider handed off by lookup")

    session = functions[_SESSION]
    resume = pci["inner_return"]["link"]  # the checked init_memory zero return and session resume
    prefix = observed["success_prefix"]
    _need(type(prefix) is list and len(prefix) == 4, "wrong session success-prefix length")
    for i, row in enumerate(prefix):
        pc = resume + 4 * i
        _need(type(row) is list and len(row) == 2 and _same_int(row[0], pc)
              and _same_int(row[1], session.word(pc)), "success prefix does not match resumed session text")
    _need(session.word(resume + 4) & 0xFF00001F == 0x35000000,
          "session success prefix lacks the native CBNZ W0 result guard")

    # Validate the instruction at the stop PC as data, not a call or a message.
    stop = observed["next_call"]
    _keys(stop, "entered operation pc returned symbol target word", "wrong next-call fields")
    _need(stop["operation"] == "BIND" and stop["symbol"] == _CONTROL
          and stop["entered"] is False and stop["returned"] is False,
          "boundary did not stop before the next control call")
    pc = resume + 4 * len(prefix)
    word = session.word(pc)
    _need(_same_int(stop["pc"], pc) and _same_int(stop["word"], word)
          and _same_int(stop["target"], control_pc) and _bl_target(pc, word) == control_pc,
          "next-call stop site or static target does not match session ELF text")
    return {"slot_initial": observed["slot_initial"], "slot_preinstalled": True,
            "native_slot_reads": len(reads), "slot_writes": len(observed["slot_writes"]),
            "observed_indirect_calls": len(indirect), "indirect_register": register,
            "receiver": dispatch["receiver"], "observed_session_entry": call["to"],
            "success_prefix_words": len(prefix),
            "next_call": {key: stop[key] for key in ("symbol", "operation", "entered", "returned")}}


def _check_outer_boundary(here, pci_raw, pci, host, functions, control_pc):
    boundary = _json(_read(here / "OUTER_BOUNDARY.json"))
    _keys(boundary, "additional_requests cohorts effects pci physical primary_returned producer schema scope",
          "wrong OUTER_BOUNDARY receipt fields")
    _need(boundary["schema"] == "w30-outer-boundary/v1" and boundary["scope"] == _OUTER_SCOPE
          and boundary["physical"] is False and boundary["primary_returned"] is False,
          "wrong outer-boundary schema or stop scope")
    _need(boundary["pci"] == _sha(pci_raw), "OUTER_BOUNDARY does not pin the checked PCI.json bytes")
    _need(boundary["effects"] == _sha(_read(here / "EFFECTS.json")),
          "OUTER_BOUNDARY does not pin EFFECTS.json bytes")
    _need(boundary["producer"] == host["source_lock"], "outer boundary and HOST producer pins differ")
    _need(_same_int(boundary["additional_requests"], 0), "outer boundary contains additional requests")
    _keys(boundary["cohorts"], "parent child", "missing paired outer-boundary cohorts")
    return {"scope": _OUTER_SCOPE, "additional_requests": boundary["additional_requests"],
            "primary_returned": False,
            "cohorts": {side: _check_outer_cohort(boundary["cohorts"][side], pci["cohorts"][side],
                                                  functions, control_pc) for side in _SIDES}}


def check() -> dict:
    """Validate the mounted PCI measurement and its separate stop receipt, read only."""
    here = _directory("W30_HERE")
    earlier = _directory("W29_HERE")
    host = _json(_read(here / "HOST.json"))
    pci_raw = _read(here / "PCI.json")
    pci = _json(pci_raw)
    _keys(pci, "cohorts guest_previous pair physical previous schema scope", "wrong PCI receipt fields")
    _need(pci["schema"] == "w30-pci/v1" and pci["scope"] == _SCOPE and pci["physical"] is False,
          "wrong W30 PCI schema or scope")
    pair = _sha(_read(here / "PAIR.json"))
    _need(type(host) is dict and pci["pair"] == host.get("pair") == pair, "wrong W30 pair digest")
    predecessors = _check_predecessors(pci, earlier)

    functions, control_pc = _bind_images(host, _directory("W30_HOST_ELFS"))
    _keys(pci["cohorts"], "parent child", "missing paired W30 PCI cohorts")
    cohorts = {side: _check_cohort(pci["cohorts"][side], host, functions) for side in _SIDES}
    outer = _check_outer_boundary(here, pci_raw, pci, host, functions, control_pc)
    return {"scope": _SCOPE, "execution": "emulated native AArch64 Linux module instructions",
            "physical": False, "pinned_relocated_elfs": len(_MODULES), "bound_symbols": len(functions),
            "modeled_support": ["allocation backing", "kernel lookup services", "bus/regmap and kernel copying"],
            "predecessor_files": predecessors, "cohorts": cohorts, "outer_boundary": outer}

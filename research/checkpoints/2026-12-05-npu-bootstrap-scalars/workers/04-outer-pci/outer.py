"""Offline proof model for the native host handoff, not a receipt adapter.

W30's intended prefix is primary PCI -> ... -> mt76_npu_init -> ... ->
airoha_npu_wlan_init_session -> airoha_npu_wlan_init_memory -> the inner
caller's resume. W29 started at the session (s2/s3); neither it nor the later
boundary measured by TX6 (s4) proves this prefix. The trusted Plan supplies the
actual primary symbol, any intervening functions, and artifact pins. No W29
load addresses are assumed to apply here.

Types below are in-memory proof inputs, not proposed capture field names. The
plan is independent of the run. A future adapter must establish provenance:
* Loaded is the measured installed body identities for this invocation, not
  digests reconstructed from the comparison ELF. Code stays fixed in scope.
* Each Step is an observed native retirement: fetched word and architectural
  states immediately before and after that same instruction. No PC setting,
  synthesized register state, or inference of execution from a static target.
* Audit covers the whole invocation from its original entry to the measured
  pre-instruction halt. Hits are a lossless projection at watched PCs of host
  instruction boundaries (including the halt). A tick is the number retired
  since entry, not a sample index. Audit also requires complete monitoring for
  substitution, steering, request injection/replay, endpoint setup/binding,
  and progress outside this assigned prefix. Missing coverage is not evidence
  of absence. Modeled ordinary kernel services outside the claimed native
  edges are allowed. Do not synthesize an audit from the selected edges.

This checks consistency with those inputs, not authenticity of an arbitrary
fabricated capture. It does not drive the firmware, prove six guest callbacks
or wire identity, complete a provider session or PCI probe, or establish
hardware ownership. ELF support is limited to fixed-address, already linked
ELF64 little-endian AArch64 executables with file-backed function symbols.
"""

from dataclasses import dataclass
from hashlib import sha256
from struct import Struct
from typing import Mapping

MT76 = "mt76_npu_init"
SESSION = "airoha_npu_wlan_init_session"
INNER = "airoha_npu_wlan_init_memory"
Ref = tuple[str, str]  # opaque local ELF key, exact ELF symbol name


class VerificationError(ValueError):
    pass


def _need(ok, reason):
    if not ok:
        raise VerificationError(reason)


@dataclass(frozen=True)
class Body:
    pc: int
    size: int
    sha256: str


@dataclass(frozen=True)
class Plan:
    elf_hashes: Mapping[str, str]
    bodies: Mapping[Ref, Body]  # may also pin supporting functions off route
    route: tuple[Ref, ...]  # first ref independently identified as primary PCI


@dataclass(frozen=True)
class Point:
    run: str
    tick: int
    pc: int


@dataclass(frozen=True)
class CPU:
    at: Point
    sp: int
    x: tuple[int, ...]  # x0 through x30, not SP or XZR


@dataclass(frozen=True)
class Step:
    before: CPU
    word: int
    after: CPU


@dataclass(frozen=True)
class Loaded:
    run: str
    bodies: Mapping[Ref, Body]


@dataclass(frozen=True)
class Audit:
    entry: Point
    halt: Point
    retired: int  # measured final host retirement count, not last sample index
    pre_instruction_halt: bool
    complete: bool
    deviations: tuple[str, ...]
    watched: frozenset[int]
    hits: tuple[Point, ...]


@dataclass(frozen=True)
class Witness:
    loaded: Loaded
    calls: tuple[Step, ...]
    inner_return: Step
    audit: Audit


_LIMIT = 1 << 64
_EH = Struct("<16sHHIQQQIHHHHHH")
_PH = Struct("<IIQQQQQQ")
_SH = Struct("<IIQQQQIIQQ")
_SYM = Struct("<IBBHQQ")


def _slice(data, off, size):
    _need(0 <= off <= off + size <= len(data), "ELF file extent out of bounds")
    return data[off:off + size]


class _ELF:
    def __init__(self, data):
        (ident, kind, machine, version, _, phoff, shoff, _, ehsize, phsize,
         phnum, shsize, shnum, _) = _EH.unpack(_slice(data, 0, _EH.size))
        _need(ident[:7] == b"\x7fELF\x02\x01\x01" and (kind, machine, version) == (2, 183, 1),
              "not a linked little-endian AArch64 ELF executable")
        _need((ehsize, phsize, shsize) == (_EH.size, _PH.size, _SH.size)
              and 0 < phnum < 0xffff and 0 < shnum < 0xff00,
              "unsupported ELF table geometry")
        self.data = data
        self.sections = tuple(_SH.iter_unpack(_slice(data, shoff, shsize * shnum)))
        self.loads = []
        for kind, flags, off, va, _, filesz, memsz, _ in _PH.iter_unpack(
                _slice(data, phoff, phsize * phnum)):
            if kind == 1:  # PT_LOAD
                _need(filesz <= memsz and va + memsz <= _LIMIT, "invalid PT_LOAD extent")
                _slice(data, off, filesz)
                if memsz:
                    self.loads.append((flags, off, va, filesz, memsz))

    def symbols(self, names):
        wanted = {name.encode(): name for name in names}
        found = {}
        for _, kind, _, _, off, size, link, _, _, entsize in self.sections:
            if kind != 2:  # SHT_SYMTAB (not a dynamic export or a table constant)
                continue
            _need(entsize == _SYM.size and size % entsize == 0
                  and 0 < link < len(self.sections), "invalid ELF symbol table")
            _, strkind, _, _, stroff, strsize, *_ = self.sections[link]
            _need(strkind == 3, "symbol names not in a string table")
            strings = _slice(self.data, stroff, strsize)
            _need(strings[:1] == b"\0", "invalid ELF string table")
            for nameoff, info, _, section, pc, length in _SYM.iter_unpack(
                    _slice(self.data, off, size)):
                if section == 0:  # undefined; not a body
                    continue
                end = strings.find(b"\0", nameoff)
                _need(end >= 0, "unterminated ELF symbol name")
                name = wanted.get(strings[nameoff:end])
                if name is None:
                    continue
                _need(name not in found, "ambiguous ELF function definition")
                _need(info & 15 == 2 and 0 < section < len(self.sections),
                      "not a section-defined STT_FUNC")
                found[name] = (pc, self._body(section, pc, length))
        _need(found.keys() == names, "missing ELF function definition")
        return found

    def _body(self, section, pc, length):
        _, kind, flags, va, off, size, *_ = self.sections[section]
        _need(kind == 1 and flags & 6 == 6, "function not in allocated executable bytes")
        delta = pc - va
        _need(pc > 0 and pc % 4 == 0 and length > 0 and length % 4 == 0
              and pc + length <= _LIMIT and 0 <= delta <= delta + length <= size,
              "invalid function symbol extent")
        # The symbol's section bytes must be the same file bytes the executable
        # load maps at this VMA; reject overlapping/conflicting load mappings.
        _need(sum(pc < base + memsz and base < pc + length
                  for _, _, base, _, memsz in self.loads) == 1,
              "function has absent or ambiguous load mapping")
        _need(any(flags & 1 and base <= pc and pc + length <= base + filesz
                  and off + delta == load_off + pc - base
                  for flags, load_off, base, filesz, _ in self.loads),
              "function section disagrees with executable load")
        return _slice(self.data, off + delta, length)


def _code(plan, images, loaded):
    _need(set(images) == set(plan.elf_hashes) == {image for image, _ in plan.bodies},
          "ELF inputs do not match pinned images")
    _need(loaded.bodies == plan.bodies, "installed body identities differ from pins")
    code = {}
    for key, elf in images.items():
        _need(type(elf) is bytes and sha256(elf).hexdigest() == plan.elf_hashes[key],
              "ELF image identity mismatch")
        names = {name for image, name in plan.bodies if image == key}
        for name, (pc, body) in _ELF(elf).symbols(names).items():
            ref = (key, name)
            _need(Body(pc, len(body), sha256(body).hexdigest()) == plan.bodies[ref],
                  "ELF function address, extent or digest mismatch")
            code[ref] = body
    spans = sorted((b.pc, b.pc + b.size) for b in plan.bodies.values())
    _need(all(end <= next_pc for (_, end), (next_pc, _) in zip(spans, spans[1:])),
          "pinned function bodies overlap")
    return code


def _u64(n):
    return type(n) is int and 0 <= n < _LIMIT


def _point(p):
    _need(type(p.run) is str and p.run and type(p.tick) is int and p.tick >= 0
          and _u64(p.pc) and p.pc > 0 and p.pc % 4 == 0, "invalid host boundary")


def _edge(step, body, code):
    pre, post = step.before, step.after
    for cpu in (pre, post):
        _point(cpu.at)
        _need(_u64(cpu.sp) and cpu.sp % 16 == 0 and type(cpu.x) is tuple
              and len(cpu.x) == 31 and all(map(_u64, cpu.x)), "invalid host register snapshot")
    _need(pre.at.run == post.at.run and post.at.tick == pre.at.tick + 1,
          "edge is not one native retirement in the same run")
    pc = pre.at.pc
    offset = pc - body.pc
    _need(0 <= offset <= len(code) - 4, "edge source outside its ELF symbol body")
    word = step.word
    _need(type(word) is int and word == int.from_bytes(code[offset:offset + 4], "little"),
          "fetched edge word differs from the ELF body")
    if word & 0xfc000000 == 0x94000000:  # BL imm26, sign-extended, relative to PC
        imm = word & 0x03ffffff
        if imm & (1 << 25):
            imm -= 1 << 26
        op, target = "bl", pc + 4 * imm
    else:
        form = word & 0xfffffc1f
        rn = (word >> 5) & 31
        _need(form in (0xd63f0000, 0xd65f0000) and rn < 31,
              "expected plain BL, BLR or RET, not a tail branch or other opcode")
        op = "blr" if form == 0xd63f0000 else "ret"
        target = pre.x[rn]  # also correct for BLR X30: read before writing link
    _need(post.at.pc == target, "evaluated branch target differs from observed next PC")
    regs = pre.x if op == "ret" else pre.x[:30] + (pc + 4,)
    _need(post.x == regs and post.sp == pre.sp, "branch register effects or link mismatch")
    return op


def check(plan: Plan, images: Mapping[str, bytes], witness: Witness) -> dict:
    """Return non-sensitive cover counts or raise VerificationError. No I/O."""
    route = plan.route
    names = tuple(name for _, name in route)
    _need(len(route) >= 4 and len(set(route)) == len(route)
          and names[-2:] == (SESSION, INNER) and names.count(SESSION) == names.count(INNER) == 1
          and names.count(MT76) == 1 and MT76 in names[1:-2]
          and all(ref in plan.bodies for ref in route), "invalid independently pinned route")
    code = _code(plan, images, witness.loaded)
    audit = witness.audit
    _point(audit.entry)
    _point(audit.halt)
    _need(audit.entry.tick == 0 and audit.entry.pc == plan.bodies[route[0]].pc
          and witness.loaded.run == audit.entry.run, "not the pinned primary entry in this run")
    _need(audit.complete is True and audit.deviations == (), "incomplete or out-of-scope run")
    _need(len(witness.calls) == len(route) - 1, "missing or extra route calls")

    states, links, ops = [], [], []
    for step, caller, callee in zip(witness.calls, route, route[1:]):
        body = plan.bodies[caller]
        op = _edge(step, body, code[caller])
        _need(op in ("bl", "blr") and step.after.at.pc == plan.bodies[callee].pc,
              "not a linking call to the pinned callee entry")
        link = step.before.at.pc + 4
        _need(link < body.pc + body.size, "call continuation outside caller body")
        states.extend((step.before, step.after))
        links.append(link)
        ops.append(op)

    ret = witness.inner_return
    inner = route[-1]
    _need(_edge(ret, plan.bodies[inner], code[inner]) == "ret", "inner exit is not a native RET")
    _need(ret.after.at.pc == links[-1] and ret.after.sp == witness.calls[-1].before.sp
          and ret.after.x[0] == 0, "inner RET did not restore its own call link, stack and zero result")
    states.extend((ret.before, ret.after))

    expected = [audit.entry]
    prior = None
    for state in states:
        p = state.at
        _need(p.run == audit.entry.run and p.tick >= expected[-1].tick,
              "edges cross runs or are out of retirement order")
        if p.tick == expected[-1].tick:
            _need(p == expected[-1] and (prior is None or state == prior),
                  "conflicting observations at the same boundary")
        else:
            expected.append(p)
        prior = state
    _need(audit.halt == ret.after.at and audit.pre_instruction_halt is True
          and type(audit.retired) is int and audit.retired == audit.halt.tick,
          "not halted before executing the inner caller's resume")
    watched = frozenset(links) | frozenset(p.pc for p in expected)
    # Monitoring outer continuations as well as entries/sites rules out a
    # previously unwound/re-entered path masquerading as this one invocation.
    for p in audit.hits:
        _point(p)
    _need(audit.watched == watched and audit.hits == tuple(expected),
          "watched boundaries missing, repeated, or inconsistent with the route")
    return {"verified_bodies": len(code), "direct_calls": ops.count("bl"),
            "indirect_calls": ops.count("blr"), "stopped_at_inner_resume": True}

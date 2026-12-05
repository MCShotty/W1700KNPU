"""Read-only link contract for the W24 normal two-argument RX service.

Use verify_stream() for a seekable binary stream or verify() for a file. See
README.md for the ELF profile, source evidence, and the scope of the proofs.
"""

import argparse
from collections import deque
from dataclasses import dataclass
import struct
from typing import BinaryIO

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile

from rv32 import BRANCHES, MASK, U32, DecodeError, Insn, branch_taken, decode_block, known_result

PUBLIC_ENTRY = 0x84009da4
PAGE_START = 0x84058800
RESUME = PUBLIC_ENTRY + 4
REPLAY_WORD = 0x00251713  # s5: slli a4,a0,2, the one displaced instruction
FORWARD = 0x84057400
PUBLISH = 0x84057200
LEGACY_FORWARD = 0x8400f1ea
LEGACY_PUBLISH = 0x8400f1b4
POP, PUT, EMPTY_DIAG = 0x84004c16, 0x84004b96, 0x8400bad6
_HELPERS = {FORWARD: 'w23_band_forward', PUBLISH: 'w23_band_publish',
            POP: 'native pop', PUT: 'native put', EMPTY_DIAG: 'native empty diagnostic'}
_LEGACY = {LEGACY_FORWARD, LEGACY_PUBLISH}
_C_BINDINGS = {'w23_band_forward': FORWARD, 'w23_band_publish': PUBLISH}
DISPATCH_SYMBOL = 'w24_rx_entry'
SERVICE_SYMBOL = 'w23_rx_service'


class ContractError(ValueError):
    """The input does not satisfy the contract, or is outside the audit profile."""


def _need(condition, message: str) -> None:
    if not condition:
        raise ContractError(message)


@dataclass(frozen=True)
class Call:
    pc: int
    target: int
    width: int
    form: str
    helper: str


@dataclass(frozen=True)
class Report:
    redirect: int
    dispatcher: int
    dispatcher_size: int
    service: int
    service_size: int
    resume: int
    page_end: int
    calls: tuple[Call, ...]


@dataclass(frozen=True)
class _Region:
    name: str
    address: int
    code: bytes
    executable: bool

    @property
    def end(self):
        return self.address + len(self.code)


@dataclass(frozen=True)
class _Function:
    name: str
    start: int
    size: int
    region: _Region

    @property
    def end(self):
        return self.start + self.size

    def instructions(self):
        offset = self.start - self.region.address
        return decode_block(self.start, self.region.code[offset:offset + self.size])


def _layout(stream, page_end, dispatch_symbol, service_symbol):
    # Verify the section-backed overlay, not an ELF loader's PT_LOAD behavior.
    stream.seek(0, 2)
    file_size = stream.tell()
    stream.seek(0)
    elf = ELFFile(stream)
    _need(elf.elfclass == 32 and elf.little_endian and elf['e_machine'] == 'EM_RISCV',
          'expected a little-endian RV32 ELF')
    _need(elf['e_type'] == 'ET_EXEC' and not (elf['e_flags'] & ~1),
          'expected a linked ET_EXEC with the RV32 soft-float ABI (RVC allowed)')
    _need(elf['e_entry'] in (PUBLIC_ENTRY, PAGE_START), 'unexpected ELF entry address')
    _need(not any(p['p_type'] in ('PT_INTERP', 'PT_DYNAMIC', 'PT_TLS') for p in elf.iter_segments()),
          'dynamic linking, interpreters and TLS are not supported')

    def file_backed(section):
        return 0 <= section['sh_offset'] <= section['sh_offset'] + section['sh_size'] <= file_size

    sections = list(elf.iter_sections())
    regions = {}
    redirect = None
    tables = []
    for index, sec in enumerate(sections):
        kind, flags, size, start = (sec[k] for k in ('sh_type', 'sh_flags', 'sh_size', 'sh_addr'))
        _need(kind not in ('SHT_DYNSYM', 'SHT_DYNAMIC'), 'unexpected dynamic symbol/link metadata')
        _need(not (size and kind in ('SHT_REL', 'SHT_RELA', 'SHT_RELR', 19)),
              f'relocations remain in {sec.name}')
        if kind == 'SHT_SYMTAB':
            tables.append(sec)
        if not size or not flags & 2:  # no bytes in the overlay
            continue
        _need(kind == 'SHT_PROGBITS' and flags in (2, 6) and file_backed(sec),
              f'{sec.name}: expected file-backed read-only allocatable bytes (text or constants)')
        end = start + size
        is_redirect = start == PUBLIC_ENTRY and size == 4 and flags == 6
        _need(is_redirect or PAGE_START <= start < end <= page_end,
              f'{sec.name}: overlay bytes outside the one redirect and RX window: {start:#x}..{end:#x}')
        _need(flags != 6 or not ((start | size) & 1), f'{sec.name}: odd executable section extent')
        data = sec.data()
        _need(len(data) == size, f'{sec.name}: short section data')
        region = _Region(sec.name, start, data, flags == 6)
        regions[index] = region
        if is_redirect:
            _need(redirect is None, 'duplicate public redirect section')
            redirect = region

    _need(redirect is not None, 'missing four-byte executable redirect at the public entry')
    ordered = sorted(regions.values(), key=lambda r: r.address)
    for left, right in zip(ordered, ordered[1:]):
        _need(left.end <= right.address, f'overlapping allocated sections {left.name} and {right.name}')
    _need(len(tables) == 1, 'expected a single static symbol table (do not strip)')
    symtab, = tables
    link = symtab['sh_link']
    _need(symtab['sh_entsize'] == 16 and symtab['sh_size'] >= 16 and symtab['sh_size'] % 16 == 0
          and file_backed(symtab) and 0 < link < len(sections)
          and sections[link]['sh_type'] == 'SHT_STRTAB' and file_backed(sections[link]),
          'malformed static symbol table')

    functions = {}
    named = {}
    bindings = set()
    wanted = {dispatch_symbol, service_symbol}
    for index, sym in enumerate(symtab.iter_symbols()):
        name, kind, ndx, addr, size = sym.name, sym['st_info']['type'], sym['st_shndx'], sym['st_value'], sym['st_size']
        if index == 0:
            _need(not (sym['st_name'] or name or addr or size) and kind == 'STT_NOTYPE'
                  and sym['st_info']['bind'] == 'STB_LOCAL' and ndx in (0, 'SHN_UNDEF'),
                  'malformed null symbol')
            continue
        _need(ndx not in (0, 'SHN_UNDEF', 'SHN_COMMON'),
              f'unresolved symbol {name or "#" + str(index)} ({ndx})')
        if name in _C_BINDINGS:
            _need(name not in bindings and ndx == 'SHN_ABS' and addr == _C_BINDINGS[name],
                  f'{name}: expected a unique absolute binding at {_C_BINDINGS[name]:#x}')
            bindings.add(name)
        if ndx == 'SHN_ABS':
            _need(name not in wanted and (kind != 'STT_FUNC' or (addr in _HELPERS and size == 0)),
                  f'{name}: invalid absolute function or required symbol')
            continue
        _need(isinstance(ndx, int) and 0 < ndx < len(sections), f'{name}: invalid symbol section {ndx}')
        region = regions.get(ndx)
        if region is not None:
            _need(region.address <= addr <= addr + size <= region.end,
                  f'{name}: symbol outside section {region.name}')
        if kind != 'STT_FUNC':
            _need(name not in wanted, f'{name}: expected a sized STT_FUNC definition')
            continue
        _need(region is not None and region.executable and size > 0 and not ((addr | size) & 1),
              f'{name}: expected a nonempty, halfword-aligned function in executable text')
        fn = _Function(name, addr, size, region)
        if name in wanted:
            _need(name not in named and region != redirect, f'{name}: duplicate or misplaced definition')
            named[name] = fn
        if region != redirect:
            other = functions.setdefault(addr, fn)
            _need(other.size == size, f'{name}: inconsistent function aliases at {addr:#x}')

    _need(wanted == named.keys(), 'missing required function symbol(s): ' + ', '.join(sorted(wanted - named.keys())))
    dispatch, service = named[dispatch_symbol], named[service_symbol]
    _need(dispatch.start == PAGE_START and service.start != dispatch.start,
          'dispatcher must start the RX window and have a distinct C service entry')
    ordered = sorted(functions.values(), key=lambda f: f.start)
    for left, right in zip(ordered, ordered[1:]):
        _need(left.end <= right.start, f'overlapping function extents {left.name} and {right.name}')
    return redirect, dispatch, service, functions


def _direct(i: Insn) -> int:
    return (i.pc + i.imm) & MASK


def _destination(i: Insn, regs) -> int:
    if i.op == 'jal':
        return _direct(i)
    base = regs[i.rs1]
    _need(isinstance(base, int), f'{i.pc:#x}: unresolved indirect control transfer ({i.size}-byte JALR)')
    return ((base + i.imm) & MASK) & ~1  # JALR reads rs1 before writing rd


_RING = object()  # exact entry a0 (unsigned word); used only in the dispatcher proof
_RETURN = object()  # ABI return address, not a concrete PC in the service scan
_TEMPS = frozenset((5, 6, 7, 28, 29, 30, 31))
_CALL_CLOBBERS = _TEMPS | frozenset(range(10, 18)) | {1}
_JUMPS = ('jal', 'jalr')
_GATE_ARITH = frozenset(('addi', 'add', 'sub', 'lui', 'auipc', 'sltiu', 'slli', 'andi', 'ori'))


@dataclass(frozen=True)
class _RingLT:
    bound: int


def _updated(regs, index, value):
    return regs[:index] + (value,) + regs[index + 1:]


def _write_result(i, regs):
    left, right = regs[i.rs1], regs[i.rs2]
    if i.op == 'addi' and i.imm == 0:
        return left
    if i.op == 'add' and (left == 0 or right == 0):
        return right if left == 0 else left
    return known_result(i, left if isinstance(left, int) else None,
                        right if isinstance(right, int) else None)


def _gate_intervals(i, regs, lo, hi):
    """Exact branch partition on the current half-open range of entry a0."""
    facts = (regs[i.rs1], regs[i.rs2])
    _need(all(v is _RING or isinstance(v, (int, _RingLT)) for v in facts),
          f'{i.pc:#x}: dispatcher branch not proved from the original ring argument')
    cuts = {lo, hi}
    for v in facts:
        if isinstance(v, _RingLT):
            cuts.update((v.bound, 0, 1, 2))  # bool threshold and a0 vs 0/1 comparisons
        elif isinstance(v, int):
            cuts.update((v, v + 1))  # equality and inequality may change here
    if i.op in ('blt', 'bge'):
        cuts.add(1 << 31)  # signed order discontinuity
    cuts = sorted(c for c in cuts if lo <= c <= hi)

    def value(v, a0):
        if v is _RING:
            return a0
        return int(a0 < v.bound) if isinstance(v, _RingLT) else v

    # In each partition the branch relation is constant, not merely sampled:
    # operands are constants, a0, or constant-valued threshold predicates there.
    for a, b in zip(cuts, cuts[1:]):
        yield a, b, branch_taken(i.op, value(facts[0], a), value(facts[1], a))


def _check_dispatch(code, service: int) -> None:
    regs = _updated((0,) + (None,) * 31, 10, _RING)
    todo = [(PAGE_START, 0, U32, regs, False, frozenset())]
    covered = 0
    steps = 0
    while todo:
        pc, lo, hi, regs, replayed, visited = todo.pop()
        steps += 1
        _need(steps <= 4096, 'dispatcher proof exceeded its path budget')
        _need(pc in code and pc not in visited,
              f'{pc:#x}: dispatcher branch/fallthrough is outside its instructions or cycles')
        i = code[pc]
        visited = visited | {pc}
        if i.op in BRANCHES:
            for a, b, taken in _gate_intervals(i, regs, lo, hi):
                todo.append((_direct(i) if taken else i.next_pc, a, b, regs, replayed, visited))
            continue
        if i.op in _JUMPS:
            _need(i.rd == 0, f'{pc:#x}: dispatcher transfers must be no-link (rd=x0)')
            dest = _destination(i, regs)
            if dest == service:
                _need(hi <= 2 and not replayed,
                      f'{pc:#x}: C route must be only ring 0/1, without prologue replay (range {lo:#x}..{hi - 1:#x})')
                covered += hi - lo
            elif dest == RESUME:
                _need(lo >= 2 and replayed,
                      f'{pc:#x}: native fallback must be only other rings, with the displaced prologue replayed')
                covered += hi - lo
            else:
                _need(dest in code, f'{pc:#x}: unexpected dispatcher destination {dest:#x}')
                todo.append((dest, lo, hi, regs, replayed, visited))
            continue
        if i.size == 4 and i.raw == REPLAY_WORD:
            _need(not replayed, f'{pc:#x}: displaced prologue executed more than once')
            replayed = True
            regs = _updated(regs, 14, None)  # a4 is now a0 << 2, not a guard/target fact
        elif i.op == 'addi' and i.rd == i.rs1 == i.imm == 0:  # NOP, including C.NOP
            pass
        else:
            _need(i.op in _GATE_ARITH and i.rd in _TEMPS,
                  f'{pc:#x}: dispatcher must preserve ABI registers and replay the exact displaced prologue')
            value = (_RingLT(i.imm & MASK) if i.op == 'sltiu' and regs[i.rs1] is _RING
                     else _write_result(i, regs))
            regs = _updated(regs, i.rd, value)
        todo.append((i.next_pc, lo, hi, regs, replayed, visited))
    _need(covered == U32, 'dispatcher did not account for all RV32 ring values')


def _scan_c(code, dispatch, service, ring):
    """Constant facts on reachable C instructions, with conservative joins."""
    at_entry = (0, _RETURN) + (None,) * 30
    states = {}
    todo = deque()
    calls = {}

    def enqueue(owner, pc, regs):
        _need(pc in code[owner], f'{pc:#x}: C branch/fallthrough is not an instruction in function {owner:#x}')
        key = (owner, pc)
        old = states.get(key)
        # A fact is usable only if every incoming path agrees. Unknown is top.
        new = regs if old is None else tuple(a if a == b else None for a, b in zip(old, regs))
        if new != old:
            states[key] = new
            todo.append(key)

    enqueue(service, service, _updated(at_entry, 10, ring))
    while todo:
        owner, pc = todo.popleft()
        regs = states[owner, pc]
        i = code[owner][pc]
        if i.op in BRANCHES:
            left, right = regs[i.rs1], regs[i.rs2]
            taken = (branch_taken(i.op, 0, 0) if i.rs1 == i.rs2 else
                     branch_taken(i.op, left, right) if isinstance(left, int) and isinstance(right, int) else None)
            if taken is not False:
                enqueue(owner, _direct(i), regs)
            if taken is not True:
                enqueue(owner, i.next_pc, regs)
        elif i.op in _JUMPS:
            if i.op == 'jalr' and i.rd == 0 and i.rs1 == 1 and i.imm == 0 and regs[1] is _RETURN:
                continue  # conventional return; a concrete ra would be checked as a jump
            dest = _destination(i, regs)
            _need(dest not in _LEGACY, f'{pc:#x}: C service transfers to legacy helper {dest:#x}')
            if i.rd == 1:
                if dest in _HELPERS:
                    form = (('c.jal' if i.op == 'jal' else 'c.jalr') if i.size == 2 else i.op)
                    calls[pc] = Call(pc, dest, i.size, form, _HELPERS[dest])
                else:
                    _need(dest in code and dest != dispatch,
                          f'{pc:#x}: unexpected C call target {dest:#x} (not a helper or local function entry)')
                    enqueue(dest, dest, at_entry)
                # The linked callee returns to pc+width and can clobber ABI scratch/args.
                after = tuple(None if r in _CALL_CLOBBERS else v for r, v in enumerate(regs))
                enqueue(owner, i.next_pc, after)
            elif i.rd == 0:
                if dest in code[owner]:
                    enqueue(owner, dest, regs)
                else:
                    _need(dest in code and dest != dispatch and regs[1] is _RETURN,
                          f'{pc:#x}: unexpected no-link C jump/tail to {dest:#x}')
                    enqueue(dest, dest, at_entry)
            else:
                raise ContractError(f'{pc:#x}: C transfer writes x{i.rd}, not ra or x0')
        else:
            if i.rd:
                # Recognize a conventional word-sized RA restore. The checker
                # relies on the compiler's ABI frame; it does not audit stack data.
                value = (_RETURN if i.op == 'lw' and i.rd == 1 and i.rs1 in (2, 8)
                         else _write_result(i, regs))
                regs = _updated(regs, i.rd, value)
            enqueue(owner, i.next_pc, regs)
    return set(calls.values())


def verify_stream(stream: BinaryIO, *, page_end: int, dispatch_symbol: str = DISPATCH_SYMBOL,
                  service_symbol: str = SERVICE_SYMBOL) -> Report:
    """Verify a linked RX overlay against a caller-supplied checked exclusive bound.

    The stream is sought from offset zero and left open. Raises ContractError
    on a contract failure or unsupported input. No source/build/device access.
    """
    _need(isinstance(page_end, int) and PAGE_START < page_end <= U32 and not page_end & 1,
          f'page end must be an exclusive even RV32 bound above {PAGE_START:#x}')
    _need(dispatch_symbol and service_symbol and dispatch_symbol != service_symbol,
          'two distinct required function names must be specified')
    try:
        redirect, dispatch, service, functions = _layout(stream, page_end, dispatch_symbol, service_symbol)
        patch = decode_block(PUBLIC_ENTRY, redirect.code)
        i = patch[PUBLIC_ENTRY]
        _need(i.size == 4 and i.op == 'jal' and i.rd == 0 and _direct(i) == PAGE_START,
              'public redirect must be a single four-byte JAL x0 to the dispatcher')
        code = {address: fn.instructions() for address, fn in functions.items()}
        _check_dispatch(code[dispatch.start], service.start)
        calls = _scan_c(code, dispatch.start, service.start, 0)
        calls.update(_scan_c(code, dispatch.start, service.start, 1))
        missing = _HELPERS.keys() - {call.target for call in calls}
        _need(not missing, 'missing reachable linked helper call(s): '
              + ', '.join(f'{_HELPERS[at]} ({at:#x})' for at in sorted(missing)))
        return Report(PUBLIC_ENTRY, dispatch.start, dispatch.size, service.start, service.size,
                      RESUME, page_end, tuple(sorted(calls, key=lambda call: (call.pc, call.target))))
    except ContractError:
        raise
    except DecodeError as exc:
        raise ContractError(str(exc)) from exc
    except (ELFError, OSError, struct.error, IndexError, KeyError, ValueError) as exc:
        raise ContractError(f'could not read ELF: {exc}') from exc


def verify(path, *, page_end: int, dispatch_symbol: str = DISPATCH_SYMBOL,
           service_symbol: str = SERVICE_SYMBOL) -> Report:
    """Read an existing local ELF and return the same report as verify_stream."""
    try:
        with open(path, 'rb') as stream:
            return verify_stream(stream, page_end=page_end, dispatch_symbol=dispatch_symbol,
                                 service_symbol=service_symbol)
    except OSError as exc:
        raise ContractError(f'could not read ELF: {exc}') from exc


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('elf', help='existing linked RX overlay ELF (read-only)')
    parser.add_argument('--page-end', required=True, type=lambda s: int(s, 0),
                        help='exclusive end of the independently checked RX window')
    parser.add_argument('--dispatch-symbol', default=DISPATCH_SYMBOL)
    parser.add_argument('--service-symbol', default=SERVICE_SYMBOL)
    opts = parser.parse_args(argv)
    try:
        report = verify(opts.elf, page_end=opts.page_end, dispatch_symbol=opts.dispatch_symbol,
                        service_symbol=opts.service_symbol)
    except ContractError as exc:
        parser.exit(1, f'RX contract failed: {exc}\n')
    print(f'RX contract OK: {report.redirect:#010x} -> {report.dispatcher:#010x}; '
          f'C entry {report.service:#010x}; native resume {report.resume:#010x}')
    for call in report.calls:
        print(f'  {call.pc:#010x}: {call.form:<6} -> {call.target:#010x}  {call.helper}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

#!/usr/bin/env python3
"""Offline audit of two registered W1700K allocator links. See README.md."""
import argparse
from dataclasses import dataclass
import hashlib
from io import BytesIO
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

BASE = 0x84000000
GETTER = 0x84005200
FALLBACK = GETTER + 4
MASK = 0xffffffff
SELECTED_SHA = '27be42175bf845f0580f2897176a6b0712eed65ff91200ee1f42e5ec44ee701c'
SELECTED_SIZE = 1099244
DRAFT_SHA = '196a123fd30e105d0a56ddccedf2a56b03ba380cfc16cdc52d6dced4988913c6'
DRAFT_ELF_SHA = 'dcc9d46d3d7bf81ca3778dbc41dcf5b20e885f4deb8f02779b50f4415cea6b1f'
# Independent review constraints (s4:7-22). Prediction uses decoded branches.
CALLBACK_RAS = (0x8400a3ae, 0x8400a39a)
CHECKED_RAS = (0x84005a34, 0x84004eca, 0x84004eee, 0x84004f2c,
               0x8400b932, 0x8400a376, 0x8400bab8, 0x8400148a)
HERE = Path(__file__).resolve().parent


class Refusal(ValueError):
    pass


def require(test, why):
    if not test:
        raise Refusal(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pinned(path, digest, role):
    data = path.read_bytes()
    require(sha(data) == digest, f'{role}: SHA-256 does not match the review pin')
    return data


@dataclass(frozen=True)
class Anchor:
    name: str
    native: int
    last: int
    kind: int
    draft: int
    size: int
    outer: int


# Original PCs and hart-0 type pairs: s2, s3, s5:50-65. Draft function
# values/sizes and OUTER call sites: s7:49-66,126-134; verified below.
ANCHORS = (
    Anchor('b928', 0x8400b928, 0x8400b94a, 1,    2214944082, 58, 2214942930),
    Anchor('baae', 0x8400baae, 0x8400bad4, 0x19, 2214944140, 54, 2214942970),
)


@dataclass(frozen=True)
class BytesAt:
    base: int
    data: bytes

    @property
    def end(self):
        return self.base + len(self.data)

    def read(self, pc, size):
        require(self.base <= pc < pc + size <= self.end and pc + size <= MASK + 1,
                f'out-of-range bytes at {pc:#x} (+{size})')
        return self.data[pc - self.base:pc - self.base + size]

    def sub(self, pc, size):
        return BytesAt(pc, self.read(pc, size))


class ElfView:
    """Only linked file-backed RV32 executable VMAs; no relocation application."""
    def __init__(self, data):
        from elftools.elf.elffile import ELFFile
        self.data = data
        self.elf = ELFFile(BytesIO(data))
        require(self.elf.elfclass == 32 and self.elf.little_endian and
                self.elf['e_machine'] == 'EM_RISCV' and self.elf['e_type'] == 'ET_EXEC',
                'need a linked little-endian RV32 executable ELF')
        require(not any(p['p_type'] in ('PT_DYNAMIC', 'PT_INTERP')
                        for p in self.elf.iter_segments()), 'dynamic ELF not supported')

    def section(self, name):
        sections = [s for s in self.elf.iter_sections() if s.name == name]
        require(len(sections) == 1, f'expected one ELF section {name}')
        s = sections[0]
        pc, n, off = (s[k] for k in ('sh_addr', 'sh_size', 'sh_offset'))
        require(s['sh_type'] == 'SHT_PROGBITS' and s['sh_flags'] & 0x807 == 6 and
                0 < pc < pc + n <= MASK + 1 and 0 <= off < off + n <= len(self.data)
                and pc % 2 == 0, f'{name}: not file-backed RX code')
        maps = [p for p in self.elf.iter_segments() if p['p_type'] == 'PT_LOAD'
                and p['p_vaddr'] < pc + n and pc < p['p_vaddr'] + p['p_memsz']]
        require(len(maps) == 1, f'{name}: missing or ambiguous load segment')
        p = maps[0]
        delta = pc - p['p_vaddr']
        require(p['p_flags'] & 3 == 1 and 0 <= delta and
                delta + n <= p['p_filesz'] <= p['p_memsz'] and
                p['p_offset'] + delta == off and p['p_offset'] + p['p_filesz'] <= len(self.data),
                f'{name}: section and executable load disagree')
        return BytesAt(pc, self.data[off:off + n])

    def function(self, name, section):
        table = self.elf.get_section_by_name('.symtab')
        require(table is not None and table['sh_type'] == 'SHT_SYMTAB', 'missing .symtab')
        symbols = table.get_symbol_by_name(name) or []
        require(len(symbols) == 1, f'expected one symbol {name}')
        s = symbols[0]
        ndx = s['st_shndx']
        require(s['st_info']['type'] == 'STT_FUNC' and isinstance(ndx, int) and
                0 < ndx < self.elf.num_sections() and self.elf.get_section(ndx).name == section,
                f'{name}: not a defined function in {section}')
        code = self.section(section)
        pc, size = s['st_value'], s['st_size']
        require_boundary(code, pc)
        return code.sub(pc, size)


def sx(v, bits):
    return (v ^ (1 << (bits - 1))) - (1 << (bits - 1))


def fetch(code, pc):
    require(pc % 2 == 0, f'unaligned instruction at {pc:#x}')
    raw = code.read(pc, 2)
    if raw[0] & 3 != 3:
        return raw
    require(raw[0] & 31 != 31, f'unsupported instruction width at {pc:#x}')
    return code.read(pc, 4)


def require_boundary(code, pc):
    require(code.base <= pc < code.end, 'instruction outside linked section')
    p = code.base
    while p < pc:
        p += len(fetch(code, p))
    require(p == pc, 'claimed link/symbol is inside an instruction')


@dataclass(frozen=True)
class Insn:
    pc: int
    raw: bytes
    op: str
    rd: int = 0
    rs1: int = 0
    rs2: int = 0
    imm: int = 0

    @property
    def after(self):
        return (self.pc + len(self.raw)) & MASK

    @property
    def relative(self):
        return (self.pc + self.imm) & MASK


def decode(code, pc):
    """Conservative decoder for the observed dispatch and straight-line RV32 prefixes."""
    raw = fetch(code, pc)
    w = int.from_bytes(raw, 'little')

    def ins(op, rd=0, rs1=0, rs2=0, imm=0):
        return Insn(pc, raw, op, rd, rs1, rs2, imm)

    if len(raw) == 4:
        op, rd, f, rs1, rs2 = w & 127, (w >> 7) & 31, (w >> 12) & 7, (w >> 15) & 31, (w >> 20) & 31
        if op in (0x17, 0x37):
            return ins('auipc' if op == 0x17 else 'lui', rd, imm=w & 0xfffff000)
        if op == 0x6f:
            i = ((w >> 31) << 20) | (w & 0xff000) | ((w >> 20 & 1) << 11) | ((w >> 21 & 1023) << 1)
            return ins('jal', rd, imm=sx(i, 21))
        if op == 0x67 and f == 0:
            return ins('jalr', rd, rs1, imm=sx(w >> 20, 12))
        if op == 0x63 and f == 0:
            i = ((w >> 31) << 12) | ((w >> 7 & 1) << 11) | ((w >> 25 & 63) << 5) | ((w >> 8 & 15) << 1)
            return ins('beq', rs1=rs1, rs2=rs2, imm=sx(i, 13))
        if op == 0x13 and f in (0, 6):
            return ins('addi' if f == 0 else 'ori', rd, rs1, imm=sx(w >> 20, 12))
        if op == 0x33 and f == 0 and w >> 25 == 0:
            return ins('add', rd, rs1, rs2)
        if op == 0x23 and f == 2:
            return ins('sw', rs1=rs1, rs2=rs2)
    else:
        q, f, r, r2 = w & 3, w >> 13, (w >> 7) & 31, (w >> 2) & 31
        ci = sx(((w >> 12 & 1) << 5) | r2, 6)
        if q == 1 and f in (1, 5):  # RV32 C.JAL / C.J
            i = (((w >> 12 & 1) << 11) | ((w >> 11 & 1) << 4) |
                 ((w >> 9 & 3) << 8) | ((w >> 8 & 1) << 10) |
                 ((w >> 7 & 1) << 6) | ((w >> 6 & 1) << 7) |
                 ((w >> 3 & 7) << 1) | ((w >> 2 & 1) << 5))
            return ins('jal', int(f == 1), imm=sx(i, 12))
        if q == 1 and f in (0, 2) and (r or (f == 0 and ci == 0)):
            return ins('addi', r, r if f == 0 else 0, imm=ci)
        if q == 1 and f == 3:
            if r == 2:
                i = (((w >> 12 & 1) << 9) | ((w >> 6 & 1) << 4) |
                     ((w >> 5 & 1) << 6) | ((w >> 3 & 3) << 7) | ((w >> 2 & 1) << 5))
                if i:
                    return ins('addi', 2, 2, imm=sx(i, 10))
            elif r and ci:
                return ins('lui', r, imm=(ci << 12) & MASK)
        if q == 0 and f == 0:
            i = (((w >> 7 & 15) << 6) | ((w >> 11 & 3) << 4) |
                 ((w >> 5 & 1) << 3) | ((w >> 6 & 1) << 2))
            if i:
                return ins('addi', 8 + (w >> 2 & 7), 2, imm=i)
        if q == 2 and f == 4 and r:
            bit12 = w >> 12 & 1
            if not r2:
                return ins('jalr', bit12, r)  # C.JR / C.JALR
            return ins('add', r, r if bit12 else 0, r2)
        if q == 2 and f == 6:
            return ins('sw', rs1=2, rs2=r2)
    raise Refusal(f'unsupported instruction {raw.hex()} at {pc:#x}')


def indirect(i, base):
    require(base is not None, 'unresolved JALR base register')
    summed = (base + i.imm) & MASK
    target = summed & ~1  # Architectural clearing of bit 0.
    require(summed == target, 'noncanonical (tagged) JALR target outside audit scope')
    return target


def outer_link(section, pc, callee):
    """s7's AUIPC/JALR links into the wrappers, NOT links into GETTER."""
    require_boundary(section, pc)
    a = decode(section, pc)
    j = decode(section, a.after)
    require(a.op == 'auipc' and a.rd != 0 and j.op == 'jalr' and len(j.raw) == 4 and
            j.rd == 1 and j.rs1 == a.rd, 'spoofed outer AUIPC/JALR link')
    require(indirect(j, a.relative) == callee, 'outer call does not reach linked symbol VMA')
    return dict(auipc=a.pc, call_pc=j.pc, bytes=(a.raw + j.raw).hex(),
                destination=callee, natural_return=j.after)


@dataclass(frozen=True)
class Prefix:
    instructions: tuple
    call: Insn
    kind: int


def allocator_prefix(body):
    # Only values proven from the linked instructions enter the static register
    # facts. In particular RA, SP, and input A0 are initially UNKNOWN.
    regs = [0] + [None] * 31
    pc, steps = body.base, []
    for _ in range(32):
        i = decode(body, pc)
        steps.append(i)
        if i.op in ('jal', 'jalr'):
            require(i.rd == 1, 'allocator transfer must link to x1 (ra)')
            dst = i.relative if i.op == 'jal' else indirect(i, regs[i.rs1])
            require(dst == GETTER, f'first link targets {dst:#x}, not the selected getter')
            require(regs[10] is not None, 'allocator ID not established by linked prefix')
            fetch(body, i.after)  # Natural return must be in the function, on the continuation.
            return Prefix(tuple(steps), i, regs[10])
        require(i.rd != 1 or i.op == 'auipc', 'non-link RA write in caller prefix')
        if i.rd == 1:
            following = decode(body, i.after)
            require(following.op == 'jalr' and following.rd == following.rs1 == 1,
                    'AUIPC to RA must be consumed by its linked JALR')
        if i.op in ('lui', 'auipc'):
            value = i.imm if i.op == 'lui' else i.relative
        elif i.op in ('addi', 'ori', 'add'):
            x, y = regs[i.rs1], regs[i.rs2] if i.op == 'add' else i.imm
            value = None if x is None or y is None else ((x | y) if i.op == 'ori' else x + y) & MASK
        else:
            require(i.op == 'sw' and i.rs1 == 2, 'non-straight-line or non-stack caller prefix')
            value = None
        if i.rd:
            regs[i.rd] = value
        pc = i.after
    raise Refusal('no allocator link in registered prefix budget')


def native_body(code, a):
    last = decode(code, a.last)
    if a.name == 'b928':
        require(last.op == 'jal' and last.rd == 0 and last.relative == 0x840048f4,
                'unexpected b928 logging tail')
    else:
        require(last.op == 'jalr' and last.rd == 0 and last.rs1 == 1 and last.imm == 0,
                'unexpected baae terminal return')
    return code.sub(a.native, last.after - a.native)


def registered_prefix(a, mode, body):
    require(a in ANCHORS and mode in ('original', 'relocated', 'same-address'), 'unregistered case')
    if mode == 'relocated':
        require((body.base, len(body.data)) == (a.draft, a.size), 'unregistered draft extent')
    else:
        require(body.base == a.native and body == native_body(body, a), 'unregistered native extent')
    p = allocator_prefix(body)
    require(p.kind == a.kind, f'{a.name}: wrong allocator ID {p.kind:#x}')
    if mode != 'relocated':
        require(p.call.pc == a.native + 6 and p.call.op == 'jal' and len(p.call.raw) == 4 and
                p.call.after == a.native + 10, 'not the reviewed native link and exact return PC')
    else:
        require(p.call.after != a.native + 10, 'relocated link overlaps the original identity')
    return p


@dataclass(frozen=True)
class Arm:
    value: int
    route: str
    steps: tuple


class Dispatch:
    """Decode and check the live detour and ALL s4 dispatch arms, not a dry-run table."""
    def __init__(self, code):
        self.site = decode(code, GETTER)
        self.tail(self.site)
        require(self.site.relative != FALLBACK, 'selected detour missing')
        pc = self.site.relative
        arms = []
        for name, values in (('callback', CALLBACK_RAS), ('checked', CHECKED_RAS)):
            for reviewed in values:
                u = decode(code, pc)
                i = decode(code, u.after)
                b = decode(code, i.after)
                require(all(len(d.raw) == 4 for d in (u, i, b)) and
                        u.op == 'lui' and u.rd == 14 and i.op == 'addi' and i.rd == i.rs1 == 14 and
                        b.op == 'beq' and (b.rs1, b.rs2) == (1, 14), 'changed RA comparison shape')
                value = (u.imm + i.imm) & MASK
                require(value == reviewed, 'changed RA comparison constant/order')
                arms.append(Arm(value, name, (u, i, b)))
                pc = b.after
        self.arms = tuple(arms)
        li = decode(code, pc)
        jump = decode(code, li.after)
        self.tail(jump)
        require(li.raw == bytes.fromhex('13070008') and jump.relative == FALLBACK,
                'changed native fallback replay/entry')
        self.routes = {'fallback': (li, jump)}
        pc = jump.after
        for name in ('checked', 'callback'):
            mv = decode(code, pc)
            j = decode(code, mv.after)
            self.tail(j)
            require(mv.raw == bytes.fromhex('93850000'), 'checked/callback route does not forward RA in a1')
            require(all(arm.steps[-1].relative == pc for arm in arms if arm.route == name),
                    f'changed branch target for {name}')
            self.routes[name] = (mv, j)
            pc = j.after
        self.body = code.sub(self.site.relative, pc - self.site.relative)
        self.targets = {name: seq[-1].relative for name, seq in self.routes.items()}
        require(len(set(self.targets.values())) == 3, 'aliased dispatcher destinations')
        require(all(t != GETTER and not self.body.base <= t < self.body.end
                    for t in self.targets.values()), 'dispatcher route loops back')
        self.ends = {name: Insn(t, fetch(code, t), 'stop') for name, t in self.targets.items()}

    @staticmethod
    def tail(i):
        require(i.op == 'jal' and len(i.raw) == 4 and i.rd == 0, 'dispatcher transfer must be JAL x0')

    def path(self, ra):
        name, steps = 'fallback', [self.site]
        for arm in self.arms:
            steps.extend(arm.steps)
            if ra == arm.value:
                name = arm.route
                break
        return name, tuple(steps) + self.routes[name] + (self.ends[name],)

    def bytes_used(self):
        return (BytesAt(self.site.pc, self.site.raw), self.body,
                *(BytesAt(i.pc, i.raw) for i in self.ends.values()))

    def check_preserved_in(self, image):
        for span in self.bytes_used():
            require(image.read(span.base, len(span.data)) == span.data,
                    'draft does not preserve the selected dispatcher/destination entry bytes')


def replay(body, p, guard, expected_route):
    """Execute actual prefix and original dispatch in Unicorn, stopping before any destination body."""
    from unicorn import (Uc, UcError, UC_ARCH_RISCV, UC_MODE_RISCV32, UC_HOOK_CODE,
                         UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_PROT_READ, UC_PROT_EXEC)
    from unicorn import riscv_const as r
    route, guard_path = guard.path(p.call.after)
    require(route == expected_route, 'unexpected exact-RA dispatch classification')
    path = p.instructions + guard_path
    branch_values = {arm.steps[-1].pc: arm.value for arm in guard.arms}
    cpu = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
    pages, seen = {}, {}
    for span in (body, *guard.bytes_used()):
        for address, byte in enumerate(span.data, span.base):
            require(seen.setdefault(address, byte) == byte, 'ambiguous emulator code bytes')
            page = address & ~4095
            pages.setdefault(page, bytearray(4096))[address - page] = byte
    stack = 0x10000000
    require(stack not in pages, 'emulator stack/code overlap')
    for page, contents in pages.items():
        cpu.mem_map(page, 4096)
        cpu.mem_write(page, bytes(contents))
        cpu.mem_protect(page, 4096, UC_PROT_READ | UC_PROT_EXEC)
    cpu.mem_map(stack, 4096, 3)  # Private R/W, non-executable stack only.
    cpu.reg_write(r.UC_RISCV_REG_SP, stack + 4096 - 16)
    # No input register or PC is installed at the dispatcher; only a real link
    # executed by the CPU starting at the function entry can produce this RA.
    trace, errors = [], []

    def memory(uc, access, address, size, value, user):
        if not stack <= address < address + size <= stack + 4096:
            errors.append('non-stack data access')
            uc.emu_stop()

    def step(uc, pc, size, user):
        if len(trace) >= len(path) or (pc, size) != (path[len(trace)].pc, len(path[len(trace)].raw)):
            errors.append(f'executed PC/width does not match decoded path at {pc:#x}')
            uc.emu_stop()
            return
        insn = path[len(trace)]
        ra, a0, a1, a4 = (uc.reg_read(reg) & MASK for reg in
                           (r.UC_RISCV_REG_RA, r.UC_RISCV_REG_A0, r.UC_RISCV_REG_A1, r.UC_RISCV_REG_A4))
        if len(trace) >= len(p.instructions) and (ra, a0) != (p.call.after, p.kind):
            errors.append('executed natural return or type disagrees with decoded link')
            uc.emu_stop()
            return
        if pc in branch_values and a4 != branch_values[pc]:
            errors.append('executed RA comparison has a different operand')
            uc.emu_stop()
            return
        trace.append(dict(pc=pc, bytes=insn.raw.hex(), ra=ra, a0=a0, a1=a1, a4=a4))
        if insn.op == 'stop':
            if (route != 'fallback' and a1 != ra) or (route == 'fallback' and a4 != 0x80):
                errors.append('bad handoff registers')
            uc.emu_stop()  # Code hook is BEFORE execution of this instruction.

    cpu.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, memory)
    cpu.hook_add(UC_HOOK_CODE, step)
    try:
        cpu.emu_start(body.base, stack, timeout=1000000, count=len(path) + 1)
    except UcError as error:
        raise Refusal(f'isolated CPU replay refused: {error}') from error
    require(not errors, '; '.join(errors))
    require(len(trace) == len(path) and trace[-1]['pc'] == guard.targets[route],
            'CPU replay did not reach the pre-execution stop')
    return dict(route=route, stop_before=trace[-1]['pc'], trace=trace)


def require_identical_body(rebuilt, original):
    require(rebuilt == original, 'source rebuild does not match every native byte at the original VMA')


def rebuild(originals, clang, ld_path):
    """Assemble reviewed mnemonics into a temporary comparison ELF, never an image."""
    src = (HERE / 'caller_rebuild.S').read_bytes()
    script = (HERE / 'caller_rebuild.ld').read_bytes()
    last = decode(originals['baae'], ANCHORS[1].last)
    with TemporaryDirectory(prefix='selected-caller-audit-') as tmp:
        root = Path(tmp)
        (root / 'caller_rebuild.S').write_bytes(src)
        (root / 'caller_rebuild.ld').write_bytes(script)
        run = subprocess.run([clang, '--target=riscv32', '-march=rv32imac_zicsr', '-mabi=ilp32',
                              '-nostdlib', f'-DAUDIT_RET32={int(len(last.raw) == 4)}',
                              f'--ld-path={ld_path}' if ld_path else '-fuse-ld=lld',
                              '-Wl,--no-relax,--build-id=none,-T,caller_rebuild.ld',
                              'caller_rebuild.S', '-o', 'comparison.elf'], cwd=root,
                             capture_output=True, text=True, timeout=60)
        require(run.returncode == 0, f'RV32 source rebuild failed: {run.stderr.strip()}')
        view = ElfView((root / 'comparison.elf').read_bytes())
        bodies = {a.name: view.function('audit_' + a.name, '.audit_' + a.name) for a in ANCHORS}
        for name, body in bodies.items():
            require_identical_body(body, originals[name])
    return bodies, dict(source_sha256=sha(src), linker_script_sha256=sha(script),
                        baae_terminal_width=len(last.raw))


def audit(selected_path, draft_path, draft_elf_path, clang='clang', ld_path=None):
    selected = BytesAt(BASE, pinned(selected_path, SELECTED_SHA, 'selected raw CODE'))
    require(len(selected.data) == SELECTED_SIZE, 'unexpected selected CODE length')
    draft = BytesAt(BASE, pinned(draft_path, DRAFT_SHA, 'draft raw CODE'))
    elf = ElfView(pinned(draft_elf_path, DRAFT_ELF_SHA, 'draft linked ELF'))
    guard = Dispatch(selected)
    guard.check_preserved_in(draft)
    originals = {a.name: native_body(selected, a) for a in ANCHORS}
    wrappers = {}
    for name in ('.cold_leaf', '.rx_startup'):
        b = elf.section(name)
        require(draft.read(b.base, len(b.data)) == b.data, f'{name}: ELF bytes do not match draft CODE at VMA')
        wrappers[name] = b
    moved, outer, prefixes = {}, {}, {}
    for a in ANCHORS:
        moved[a.name] = elf.function('w19_' + a.name, '.rx_startup')
        prefixes[a.name] = registered_prefix(a, 'relocated', moved[a.name])
        outer[a.name] = outer_link(wrappers['.cold_leaf'], a.outer, moved[a.name].base)
    rebuilt, source = rebuild(originals, clang, ld_path)
    rows = []
    for a in ANCHORS:
        cases = []
        for mode, body, wanted in (('original', originals[a.name], 'checked'),
                                   ('relocated', moved[a.name], 'fallback'),
                                   ('same-address', rebuilt[a.name], 'checked')):
            p = prefixes[a.name] if mode == 'relocated' else registered_prefix(a, mode, body)
            result = replay(body, p, guard, wanted)
            cases.append(dict(mode=mode, vma=body.base, size=len(body.data), body_sha256=sha(body.data),
                              allocator_id=p.kind, call_pc=p.call.pc, link_bytes=p.call.raw.hex(),
                              link_register=p.call.rd, target=GETTER, natural_return=p.call.after, **result))
        require(cases[0]['trace'] == cases[2]['trace'], 'source rebuild changes actual guard trace')
        rows.append(dict(anchor=a.name, draft_outer_call=outer[a.name], cases=cases))
    return dict(schema='selected-caller-binding/v1', scope='hart-0 typed dispatch handoff; no destination executed',
                inputs=dict(selected_code=SELECTED_SHA, selected_base=BASE, selected_size=SELECTED_SIZE,
                            draft_code=DRAFT_SHA, draft_elf=DRAFT_ELF_SHA),
                dispatch=dict(site=GETTER, vma=guard.body.base, sha256=sha(guard.body.data),
                              targets=guard.targets, checked_ras=[a.value for a in guard.arms if a.route == 'checked'],
                              callback_ras=[a.value for a in guard.arms if a.route == 'callback']),
                rebuild=source, anchors=rows)


def encode(result):
    return (json.dumps(result, sort_keys=True, indent=2) + '\n').encode('ascii')


def check_evidence(report_bytes, recomputed_bytes):
    require(report_bytes == recomputed_bytes, 'claimed evidence differs from fresh pinned execution')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--selected-code', type=Path, required=True)
    parser.add_argument('--draft-code', type=Path, required=True)
    parser.add_argument('--draft-elf', type=Path, required=True)
    parser.add_argument('--clang', default='clang')
    parser.add_argument('--ld-path', help='optional local absolute path to ld.lld')
    parser.add_argument('--check', type=Path, help='compare a prior canonical report against a fresh rerun')
    args = parser.parse_args()
    try:
        fresh = encode(audit(args.selected_code, args.draft_code, args.draft_elf, args.clang, args.ld_path))
        if args.check:
            check_evidence(args.check.read_bytes(), fresh)
            print('caller-binding evidence matches fresh audit')
        else:
            print(fresh.decode('ascii'), end='')
    except (Refusal, OSError, ImportError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f'caller-binding audit refused: {error}\n')


if __name__ == '__main__':
    main()

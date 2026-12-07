"""Static W31 CODE/ELF qualification. No loading, execution, or I/O here."""
from dataclasses import dataclass
from hashlib import sha256
from struct import Struct, unpack_from

BASE = 0x84000000
BUILDER, FIRST, WAIT, DELAY, RETRY, SPAN = (
    0x84004E76, 0x84004F0A, 0x84004F0E, 0x84004F12, 0x84004F16, 0x84004F1A
)
ROUTE, ISLAND_SIZE = 0x8405D000, 2048
LEAF = ROUTE + 44
SPECS = {
    '.rw_first': (FIRST, 4, 'w31_first'),
    '.rw_retry': (RETRY, 4, 'w31_retry'),
    '.rw_route': (ROUTE, 44, 'w31_wait_route'),
    '.rw_text': (LEAF, 10, 'w31_read_resident'),
}
W30 = {
    '.sc_band0': (2214649024, 26), '.sc_force': (2214648526, 100),
    '.sc_routes': (2214971392, 216), '.sc_text': (2214971608, 28),
}
# c.lw a5,0(s0) and the entire following compressed branch, little endian.
PREIMAGES = {FIRST: bytes.fromhex('1c4099e7'), RETRY: bytes.fromhex('1c40fddb')}
CHANGED = 54


class ContractError(ValueError):
    pass


def need(ok, message):
    if not ok:
        raise ContractError(message)


def digest(data):
    return sha256(data).hexdigest()


def take(data, offset, size):
    need(0 <= offset <= len(data) and 0 <= size <= len(data) - offset,
         'byte range out of bounds')
    return data[offset:offset + size]


def at(code, pc, size):
    return take(code, pc - BASE, size)


def table(parent, key):
    value = parent.get(key) if isinstance(parent, dict) else None
    need(isinstance(value, dict), f'missing or invalid {key} record')
    return value


def cstring(data, offset):
    need(0 <= offset < len(data), 'ELF string index out of bounds')
    end = data.find(b'\0', offset)
    need(end >= 0, 'unterminated ELF string')
    return data[offset:end].decode('utf-8', errors='surrogateescape')


EH = Struct('<16sHHIIIIIHHHHHH')
SH = Struct('<10I')
SYM = Struct('<IIIBBH')


@dataclass(frozen=True)
class Section:
    name: str
    kind: int
    flags: int
    pc: int
    size: int
    data: bytes
    link: int
    entsize: int


class Elf32:
    def __init__(self, blob):
        ident, kind, machine, version, _, _, shoff, _, ehsize, _, _, entsize, count, names = (
            EH.unpack(take(blob, 0, EH.size))
        )
        need(ident[:7] == b'\x7fELF\x01\x01\x01' and (machine, version) == (243, 1)
             and kind in (1, 2) and ehsize == EH.size, 'not a little-endian RV32 ELF')
        need(shoff >= EH.size and entsize == SH.size and 0 < names < count,
             'invalid ELF section table')
        rows = list(SH.iter_unpack(take(blob, shoff, count * entsize)))
        strings = rows[names]
        need(strings[1] == 3 and not any(rows[0]), 'invalid ELF section strings/null section')
        strings = take(blob, strings[4], strings[5])
        self.kind = kind
        self.sections = []
        for name, typ, flags, pc, off, n, link, _, _, entry in rows:
            need(pc + n <= 1 << 32, 'ELF section address wraps')
            self.sections.append(Section(cstring(strings, name), typ, flags, pc, n,
                                         b'' if typ == 8 else take(blob, off, n), link, entry))

    def symbols(self, wanted):
        found = {}
        for sec in self.sections:
            if sec.kind != 2:  # SHT_SYMTAB, not a dynamic import table
                continue
            need(sec.entsize == SYM.size and sec.size % SYM.size == 0
                 and 0 < sec.link < len(self.sections), 'invalid ELF symbol table')
            strings = self.sections[sec.link]
            need(strings.kind == 3, 'invalid ELF symbol strings')
            for name, pc, n, info, _, index in SYM.iter_unpack(sec.data):
                key = cstring(strings.data, name)
                if key in wanted:
                    need(key not in found and 0 < index < len(self.sections)
                         and info & 15 in (0, 2), f'invalid/duplicate ELF symbol {key}')
                    found[key] = (pc, n, index)
        need(found.keys() == set(wanted), 'missing W31 ELF symbols')
        return found


def original_elf(blob):
    """Check original words at their VAs, or as unique aligned unplaced fragments."""
    elf = Elf32(blob)
    placements = {}
    for pc, word in PREIMAGES.items():
        mapped = [s for s in elf.sections if elf.kind == 2 and s.flags & 2
                  and s.pc < pc + 4 and pc < s.pc + s.size and s.size]
        if mapped:
            need(len(mapped) == 1 and mapped[0].kind == 1 and mapped[0].flags & 4,
                 'ambiguous or non-executable original ELF mapping')
            sec = mapped[0]
            need(take(sec.data, pc - sec.pc, 4) == word, 'original ELF preimage mismatch')
            placements[pc] = 'native-address'
        else:
            count = 0
            for sec in elf.sections:
                if sec.kind == 1 and sec.flags & 4:
                    off = sec.data.find(word)
                    while off >= 0:
                        count += (sec.pc + off) % 2 == 0
                        need(count <= 1, 'ambiguous unplaced original ELF preimage')
                        off = sec.data.find(word, off + 1)
            need(count == 1, 'missing original ELF preimage')
            placements[pc] = 'aligned-fragment'
    return placements


def signed(x, width):
    top = 1 << (width - 1)
    return (x ^ top) - top


def rd(w):
    return (w >> 7) & 31


def rs1(w):
    return (w >> 15) & 31


def rs2(w):
    return (w >> 20) & 31


def jal(w, pc):
    need(w & 127 == 0x6f, 'expected a 32-bit JAL word')
    delta = (w >> 31 << 20) | (w & 0xff000) | (w >> 20 & 1) << 11 | (w >> 21 & 1023) << 1
    return rd(w), (pc + signed(delta, 21)) & 0xffffffff


def cb_target(w, pc):
    delta = ((w >> 12 & 1) << 8 | (w >> 10 & 3) << 3 | (w >> 5 & 3) << 6
             | (w >> 3 & 3) << 1 | (w >> 2 & 1) << 5)
    return pc + signed(delta, 9)


def native_truth(parent):
    out = {}
    for label, pc in (('first', FIRST), ('retry', RETRY)):
        word = at(parent, pc, 4)
        need(word == PREIMAGES[pc], f'{label}: native compressed preimage mismatch')
        _, branch = unpack_from('<HH', word)
        target, fallthrough = cb_target(branch, pc + 2), pc + 4
        zero, nonzero = (fallthrough, target) if branch & 0x2000 else (target, fallthrough)
        need((zero, nonzero) == (WAIT, SPAN), f'{label}: native truth table mismatch')
        out[label] = dict(zero=zero, nonzero=nonzero)
    return out


def insn(data, off):
    lo = int.from_bytes(take(data, off, 2), 'little')
    n = 4 if lo & 3 == 3 else 2
    return n, int.from_bytes(take(data, off, n), 'little')


def read_leaf(data, pin):
    """Exact measured leaf pins the declaration; decoding checks the no-arg ABI."""
    need(digest(data) == pin, 'unattested fixed resident leaf')
    n, w = insn(data, 0)
    if n == 4 and w & 127 in (0x17, 0x37):  # AUIPC or LUI
        reg = rd(w)
        base = (w & 0xfffff000) + (LEAF if w & 127 == 0x17 else 0)
    elif n == 2 and w & 0xe003 == 0x6001:  # C.LUI (not C.ADDI16SP)
        reg = rd(w)
        base = signed((w >> 12 & 1) << 5 | (w >> 2 & 31), 6) << 12
    else:
        raise ContractError('resident leaf is not an absolute-address materialization')
    need(reg not in (0, 1, 2), 'resident leaf clobbers zero/link/sp')
    m, load = insn(data, n)
    if m == 4:
        need(load & 0x707f == 0x2003 and rd(load) == 10 and rs1(load) == reg,
             'resident leaf must load a0 solely from the fixed address')
        offset = signed(load >> 20, 12)
    else:
        need(load & 0xe003 == 0x4000 and 8 + (load >> 2 & 7) == 10
             and 8 + (load >> 7 & 7) == reg, 'resident leaf is not a fixed C.LW')
        offset = (load >> 10 & 7) << 3 | (load >> 6 & 1) << 2 | (load >> 5 & 1) << 6
    addr = (base + offset) & 0xffffffff
    need(addr != 0 and addr % 4 == 0, 'resident word is not aligned')
    k, ret = insn(data, n + m)
    need((k, ret) in ((2, 0x8082), (4, 0x00008067)) and n + m + k == len(data),
         'resident leaf must return via ra with no further instructions')
    return addr, reg


def route_op(n, w, pc):
    """Decode just the stack, move, call, test and rejoin vocabulary."""
    d, a, b = rd(w), rs1(w), rs2(w)
    if n == 4:
        op = w & 0x707f
        imm = signed(w >> 20, 12)
        if w & 127 == 0x6f:
            return ('jal', *jal(w, pc))
        if op == 0x13:
            if d == a == 2:
                return ('frame', imm)
            if imm == 0:
                return ('move', d, a)
        if w & 0xfe00707f == 0x33 and (a == 0 or b == 0):
            return ('move', d, a or b)
        if op == 0x2003 and a == 2:
            return ('load', d, imm)
        if op == 0x2023 and a == 2:
            return ('store', b, signed((w >> 25) << 5 | d, 12))
        if w & 127 == 0x17 and d == 1:
            return ('auipc', pc + (w & 0xfffff000))
        if op == 0x67 and d == a == 1:
            return ('callr', imm)
        if op in (0x63, 0x1063):
            delta = (w >> 31 << 12 | (w >> 7 & 1) << 11 | (w >> 25 & 63) << 5
                     | (w >> 8 & 15) << 1)
            return ('branch', a, b, op == 0x1063, pc + signed(delta, 13))
    else:
        key = w & 0xe003
        if key == 0x0001 and d == 2:
            return ('frame', signed((w >> 12 & 1) << 5 | (w >> 2 & 31), 6))
        if key == 0x6001 and d == 2:
            delta = ((w >> 12 & 1) << 9 | (w >> 6 & 1) << 4 | (w >> 5 & 1) << 6
                     | (w >> 3 & 3) << 7 | (w >> 2 & 1) << 5)
            return ('frame', signed(delta, 10))
        if key == 0x4002:
            return ('load', d, (w >> 12 & 1) << 5 | (w >> 4 & 7) << 2 | (w >> 2 & 3) << 6)
        if key == 0xc002:
            return ('store', w >> 2 & 31, (w >> 9 & 15) << 2 | (w >> 7 & 3) << 6)
        if w & 0xf003 == 0x8002 and w >> 2 & 31:
            return ('move', d, w >> 2 & 31)
        if key in (0xc001, 0xe001):
            return ('branch', 8 + (w >> 7 & 7), 0, key == 0xe001, cb_target(w, pc))
        if key == 0x2001:  # RV32 C.JAL (never used for the no-link rejoin words)
            delta = ((w >> 12 & 1) << 11 | (w >> 11 & 1) << 4 | (w >> 9 & 3) << 8
                     | (w >> 8 & 1) << 10 | (w >> 7 & 1) << 6 | (w >> 6 & 1) << 7
                     | (w >> 3 & 7) << 1 | (w >> 2 & 1) << 5)
            return ('jal', 1, pc + signed(delta, 12))
    raise ContractError(f'unexpected route instruction at {pc:#x}')


def prove_route(data, resident_reg):
    ops, off = {}, 0
    while off < len(data):
        n, word = insn(data, off)
        ops[ROUTE + off] = (n, route_op(n, word, ROUTE + off))
        off += n
    initial = [0] + [object() for _ in range(31)]
    resident, clobber = object(), object()

    def path(zero, rejoin):
        regs = initial.copy()
        sp, pc, slots, seen = 0, ROUTE, {}, set()
        call = test = high = None
        while True:
            need(pc in ops and pc not in seen, 'route leaves instruction boundaries or loops')
            seen.add(pc)
            n, (op, *arg) = ops[pc]
            after = pc + n
            need(high is None or op == 'callr', 'AUIPC not paired with a linked reader call')
            if op == 'frame':
                sp += arg[0]
                need(-64 <= sp <= 0 and sp % 16 == 0 and arg[0] != 0, 'invalid route stack frame')
                slots = {pos: value for pos, value in slots.items() if pos >= sp}
            elif op in ('load', 'store'):
                reg, disp = arg
                pos = sp + disp
                need(sp <= pos <= -4 and pos % 4 == 0 and reg != 2,
                     'route stack access outside its private frame')
                if op == 'store':
                    need(regs[reg] in initial, 'route stores a non-original value')
                    slots[pos] = regs[reg]
                else:
                    need(reg not in (0, 2) and pos in slots, 'route restores from an unsaved slot')
                    regs[reg] = slots[pos]
            elif op == 'move':
                d, a = arg
                need(d not in (0, 2) and a != 2, 'unexpected route move')
                regs[d] = regs[a]
            elif op == 'auipc':
                high = arg[0]
            elif op == 'branch':
                a, b, nz, target = arg
                need(call is not None and test is None and
                     ((a == 0 and regs[b] is resident) or (b == 0 and regs[a] is resident)),
                     'route test is not solely the read result against zero')
                test = pc
                if zero != nz:
                    after = target
            else:  # Direct JAL or the JALR of an AUIPC/linked-call pair.
                if op == 'callr':
                    need(high is not None, 'indirect reader call is not fixed')
                    link_reg, target = 1, (high + arg[0]) & 0xfffffffe
                    high = None
                else:
                    link_reg, target = arg
                if link_reg == 0:
                    need(n == 4 and target == rejoin and call is not None and test is not None,
                         'wrong unconditional no-link rejoin word')
                    need(sp == 0 and regs[15] is resident and
                         all(regs[i] is initial[i] for i in range(32) if i != 15),
                         'route does not restore original registers except a5')
                    return seen, call, test, pc
                need(link_reg == 1 and target == LEAF and call is None,
                     'route does not link exactly once to the C leaf')
                call = dict(pc=pc, target=target, link=after)
                regs[1], regs[resident_reg], regs[10] = after, clobber, resident
            pc = after

    z, call, test, wait_word = path(True, WAIT)
    nz, other_call, other_test, span_word = path(False, SPAN)
    need(z | nz == ops.keys() and (call, test) == (other_call, other_test)
         and wait_word != span_word, 'incomplete or ambiguous route coverage')
    return dict(pc=ROUTE, call=call, test_pc=test,
                joins={'zero': dict(pc=wait_word, target=WAIT),
                       'nonzero': dict(pc=span_word, target=SPAN)})


def verify_images(parent, child, candidate_elf, stock_elf, reference_elf, build, previous,
                  *, leaf_pin):
    """Verify byte snapshots against the W31 and W30 PAIR build records."""
    need(isinstance(build, dict) and isinstance(previous, dict), 'missing build records')
    need(len(parent) == len(child) and BASE + len(parent) <= 1 << 32,
         'flat CODE image lengths disagree or wrap')
    need(at(parent, ROUTE, ISLAND_SIZE) == bytes(ISLAND_SIZE), 'parent W31 island is not zero')
    hashes = {key: digest(blob) for key, blob in (
        ('parent_code', parent), ('code', child), ('elf', candidate_elf),
        ('reference_elf', reference_elf), ('stock_elf', stock_elf),
    )}
    for key in ('parent_code', 'code', 'elf', 'reference_elf'):
        need(hashes[key] == build.get(key), f'{key} measurement mismatch')
    need(hashes['parent_code'] == previous.get('code'), 'W30 parent CODE identity mismatch')
    need(build.get('different_code_bytes') == CHANGED, 'PAIR declares the wrong CODE delta')

    native = native_truth(parent)
    stock, reference = original_elf(stock_elf), original_elf(reference_elf)
    need(at(parent, WAIT, 4) == bytes.fromhex('13054006'), 'native delay argument is not 100')
    dest, target = jal(unpack_from('<I', at(parent, DELAY, 4))[0], DELAY)
    need(dest == 1 and DELAY + 4 == RETRY, 'native delay does not link to retry')
    need(at(child, WAIT, RETRY - WAIT) == at(parent, WAIT, RETRY - WAIT),
         'native delay or its argument changed')

    elf = Elf32(candidate_elf)
    alloc = [(i, s) for i, s in enumerate(elf.sections) if s.flags & 2 and s.size]
    need(elf.kind == 2 and len(alloc) == len(SPECS) and {s.name for _, s in alloc} == SPECS.keys(),
         'unexpected candidate allocated ELF sections')
    entries = table(build, 'sections')
    sym_records = table(build, 'symbols')
    need(entries.keys() == SPECS.keys(), 'PAIR candidate section inventory mismatch')
    need(sym_records.keys() == {sym for _, _, sym in SPECS.values()}, 'PAIR symbol inventory mismatch')
    symbols = elf.symbols(sym_records)
    sections, section_data = {}, {}
    for i, s in alloc:
        pc, n, sym = SPECS[s.name]
        need((s.pc, s.size, s.kind, s.flags & 7) == (pc, n, 1, 6),
             f'{s.name}: wrong ELF location, size, type or permissions')
        need(at(child, pc, n) == s.data, f'{s.name}: ELF and flat CODE differ')
        sections[s.name] = dict(pc=pc, bytes=n, sha256=digest(s.data))
        need(entries[s.name] == sections[s.name], f'{s.name}: PAIR section mismatch')
        need(symbols[sym] == (pc, n, i) and sym_records[sym] == dict(pc=pc, bytes=n),
             f'{sym}: wrong location, length or containing section')
        section_data[s.name] = s.data
    for pc, sec in ((FIRST, '.rw_first'), (RETRY, '.rw_retry')):
        need(jal(unpack_from('<I', section_data[sec])[0], pc) == (0, ROUTE),
             f'{sec}: decision is not a no-link jump to the shared route')
    address, resident_reg = read_leaf(section_data['.rw_text'], leaf_pin)
    route = prove_route(section_data['.rw_route'], resident_reg)
    route.update(entry_sites=[FIRST, RETRY], leaf=dict(pc=LEAF, read_address=address))

    owner = table(build, 'superseded')
    before, after = at(parent, BUILDER, 212), at(child, BUILDER, 212)
    inheritance = dict(section='.setup_builder', generation='2026-12-05-npu-pool-setup',
                       pc=BUILDER, bytes=212, sites=[FIRST, RETRY], changed=8,
                       unchanged_outside=204, before=digest(before), after=digest(after))
    need(owner == inheritance, 'W28 builder extent or before/after measurement mismatch')
    changed_sites = [BUILDER + i for i, (a, b) in enumerate(zip(before, after)) if a != b]
    need(changed_sites == [pc + i for pc in (FIRST, RETRY) for i in range(4)],
         'W28 builder changes outside the two four-byte decisions or incomplete supersession')
    inheritance['allowed_spans'] = [dict(pc=pc, bytes=4) for pc in (FIRST, RETRY)]

    w30, earlier = table(previous, 'sections'), {}
    need(w30.keys() == W30.keys(), 'W30 section inventory mismatch')
    for name, (pc, n) in W30.items():
        raw = at(parent, pc, n)
        earlier[name] = dict(pc=pc, bytes=n, sha256=digest(raw))
        need(pc + n <= ROUTE or ROUTE + ISLAND_SIZE <= pc, 'W31 island overlaps a W30 section')
        need(w30[name] == earlier[name] and at(child, pc, n) == raw, f'{name}: W30 inheritance mismatch')

    cursor = BASE
    for pc, n, _ in sorted(SPECS.values()):
        need(at(parent, cursor, pc - cursor) == at(child, cursor, pc - cursor),
             f'unaffected CODE gap before {pc:#x} changed')
        cursor = pc + n
    need(parent[cursor - BASE:] == child[cursor - BASE:], 'unaffected CODE tail changed')
    changed = sum(a != b for a, b in zip(parent, child))
    need(changed == CHANGED, f'expected {CHANGED} different CODE bytes, measured {changed}')
    labels = (('first', FIRST), ('retry', RETRY))
    return dict(hashes=hashes, different_code_bytes=changed, sections=sections, symbols=sym_records,
                original=dict(truth_tables=native, stock={k: stock[pc] for k, pc in labels},
                              reference={k: reference[pc] for k, pc in labels}),
                native_delay=dict(pc=DELAY, target=target, link=RETRY, argument=100),
                route=route, superseded=inheritance, w30_sections=earlier,
                parent_zero_island_bytes=ISLAND_SIZE,
                unchanged_gap_bytes=len(parent) - sum(n for _, n, _ in SPECS.values()))

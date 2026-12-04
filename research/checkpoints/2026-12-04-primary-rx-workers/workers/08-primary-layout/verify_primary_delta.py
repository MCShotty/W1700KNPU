#!/usr/bin/env python3
"""Read-only raw stage -> primary RX delta audit (Python 3.10+, pyelftools).

CLI: --stage and --primary contain CODE.bin/DATA.bin. Import verify() to
check in-memory pairs; it returns a report or raises Refused. The reference
ELF and selected manifest are independent, trusted inputs, not candidate
receipts. This verifies layout and static transfers, not C semantics or
runtime call/return. It does not build, load, run or publish a pair.
"""
import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from struct import pack
import sys

from elftools.elf.elffile import ELFFile

Pair = tuple[bytes, bytes]
CODE, SRAM = 0x84000000, 0x3e900000
SITE, ENTRY, LIMIT = 0x8400a3f6, 0x84055200, 0x84056000
SECTION, PUBLIC, ADAPTER = '.rx_primary', 'rxp_consume', 'rxp_selected_defer0'
HELPERS = {'rxp_publish': 0x8400f8be, 'rxp_free': 0x84004d0e}
DEFER_NAME, DEFER_SITE = 'rxp_defer_site', 0x8400a5b6
SELECTED_TAIL, EPILOGUE, FALLBACK = 0x840528bc, 0x8400a4fa, 0x8400a5ba
LANE1_FAILURE = 0x8400a5e4
TAIL_BYTES = bytes.fromhex('63940c006f70bbc383270d006f703bcf')
# Native a4fa..a516: c.lwsp ra, s0..s11, c.addi16sp +80, c.jr ra.
RESTORE = bytes.fromhex('b640 2644 9644 0649 f259 625a d25a 425b b25b 225c 925c 025d f24d 6161 8280')
# RV32 register numbers and word offsets in the a3f6..a410 frame.
SAVES = dict(zip((1, 8, 9, *range(18, 28)), range(76, 27, -4)))
STAGE_ID = (
    'bbc22f7d427f8503bbfbe7013500ed22992658b7cdc8b442d4878b6aa4e093ad',
    'b7d5e65fcc854dc58a4e08516478b945002c73980565f68365c26de3cc60a7d1',
)
PREIMAGE = bytes.fromhex('5d7166d2')
CALLERS = (0x8400e500, 0x8400e510)
GATES = {0x8400e440: 0x84045ad0, 0x8400e4d4: 0x84045bdc}
STAGE_HOOK, STAGE_ENTRY, STAGE_RESUME = 0x8400e51e, 0x84054b00, 0x8400e636
STAGE_TEXT = (STAGE_ENTRY, STAGE_ENTRY + 896)
READER_TEXT = (0x84054400, 0x84054400 + 1654)
PRIOR_TEXT = ((0x8405403c, 0x8405403c + 308), (0x84054200, 0x84054200 + 358),
              READER_TEXT, STAGE_TEXT)
DESC, TAG_AT = 0x6400, 0x3f000
HASH_LO, HASH_HI = 0x6440, 0x6460
TAG = pack('<8I', 0x32504e57, 2, 32, 0x7996, DESC, 128, 1, 0)
SLOTS = ((0x6300, 48), (0x6380, 20), (0x63a0, 8))
U32 = (1 << 32) - 1


class Refused(ValueError):
    """The inputs did not establish the permitted raw delta."""


def need(ok, reason):
    if not ok:
        raise Refused(reason)


def _pair(pair, label):
    need(type(pair) is tuple and len(pair) == 2 and all(type(x) is bytes for x in pair),
         f'{label}: expected (CODE bytes, DATA bytes)')
    return pair


def _signed(n, bits):
    sign = 1 << (bits - 1)
    return (n ^ sign) - sign


def _jdelta(w):
    imm = ((w >> 31) << 20) | (w & 0xff000) | ((w >> 9) & 0x800) | ((w >> 20) & 0x7fe)
    return _signed(imm, 21)


def _jal(raw, pc, rd):
    w = int.from_bytes(raw, 'little')
    if len(raw) == 4 and (w & 0xfff) == (0x6f | (rd << 7)):
        return (pc + _jdelta(w)) & U32
    return None


def _selected_route(at):
    need(_jal(at(DEFER_SITE), DEFER_SITE, 0) == SELECTED_TAIL,
         'stage: selected defer site must be JAL x0 to 0x840528bc')
    tail = at(SELECTED_TAIL, 16)
    # bne s9,x0,+8; JAL x0 to epilogue; lw a5,0(s10); JAL x0 to a5ba.
    need(tail == TAIL_BYTES, 'stage: wrong selected defer tail bytes')
    need(_jal(tail[4:8], SELECTED_TAIL + 4, 0) == EPILOGUE and
         _jal(tail[12:], SELECTED_TAIL + 12, 0) == FALLBACK,
         'stage: wrong selected defer tail routes')
    need(at(EPILOGUE, len(RESTORE)) == RESTORE, 'stage: wrong native defer epilogue')
    # a5ba increments the +6c counter via the original continuation a582.
    need(at(FALLBACK, 6) == bytes.fromhex('9387c706 d1b7'), 'stage: wrong native defer fallback')
    # a5b2 beq s9,s11,a5e4. The native lane-1 failure bypasses the detour;
    # a5e4 loads its own stats base, adds 0x6c and jumps to the same a582.
    need(at(0x8400a5b2) == bytes.fromhex('6389bc03') and
         at(LANE1_FAILURE, 10) == bytes.fromhex('83270b00 9387c706 59bf'),
         'stage: wrong native lane-1 failure route')


def _stage(code, data):
    need(TAG_AT + len(TAG) <= len(code) <= 0x200000, 'stage: raw CODE length')
    need(len(data) == DESC + 128, 'stage: raw DATA length')
    ch = sha256(code)
    identity = ch.hexdigest(), sha256(data).hexdigest()
    need(identity == STAGE_ID, 'stage: wrong pinned raw identity')
    need(code[TAG_AT:TAG_AT + len(TAG)] == TAG, 'stage: raw CODE tag')
    for off, size in SLOTS:
        need(data[off:off + size] == bytes(size), f'stage: nonzero raw slot at {off:#x}')
    header = pack('<16I', 0x32504e57, 2, 128, 0x7996, 1, CODE, len(code), len(data), SRAM,
                  0x6300, 0x6380, 20, 0x63a0, 8, 256, DESC)
    need(data[DESC:] == header + ch.digest() + sha256(data[:DESC]).digest(), 'stage: raw descriptor')

    def at(addr, size=4):
        off = addr - CODE
        return code[off:off + size]

    need(at(SITE) == PREIMAGE, 'stage: unexpected two-parcel public prologue')
    for caller in CALLERS:
        need(_jal(at(caller), caller, 1) == SITE, f'stage: wrong primary caller at {caller:#x}')
    for src, dst in (*GATES.items(), (STAGE_HOOK, STAGE_ENTRY)):
        need(_jal(at(src), src, 0) == dst, f'stage: wrong existing detour at {src:#x}')
    _selected_route(at)
    return identity


def _occupied(manifest):
    layout = manifest.get('memory_layout') if isinstance(manifest, dict) else None
    need(isinstance(layout, dict) and 'occupied' in layout, 'placement: missing selected reservation map')
    for rows in (layout['occupied'], manifest.get('sections', [])):
        need(isinstance(rows, list), 'placement: invalid interval list')
        for row in rows:
            need(isinstance(row, dict), 'placement: invalid interval row')
            lo, hi = row.get('start'), row.get('end')
            need(type(lo) is int and type(hi) is int and 0 <= lo < hi <= (1 << 32),
                 'placement: invalid interval bounds')
            yield lo, hi


def _parcels(body, compressed):
    insns, off = {}, 0
    while off < len(body):
        parcel = body[off] & 31
        n = 4 if parcel & 3 == 3 else 2
        need(parcel != 31 and off + n <= len(body), 'ELF: unsupported or split instruction parcel')
        need(n == 4 or compressed, 'ELF: compressed parcel without RVC flag')
        insns[ENTRY + off] = n, int.from_bytes(body[off:off + n], 'little')
        off += n
    return insns


def _check_adapter(insns, lo, hi):
    frame = [(pc, n, w) for pc, (n, w) in insns.items() if lo <= pc < hi]
    need(len(frame) == len(SAVES) + 3, 'ELF: wrong defer adapter instruction count')
    # c.addi16sp sp,-80 or addi sp,sp,-80, then only word stores to sp.
    need(frame[0][1:] in ((2, 0x715d), (4, 0xfb010113)), 'ELF: defer adapter must allocate 80 bytes')
    remaining = SAVES.copy()
    for pc, n, w in frame[1:-2]:
        if n == 2 and w & 0xe003 == 0xc002:  # C.SWSP
            reg = (w >> 2) & 31
            off = ((w >> 7) & 3) * 64 + ((w >> 9) & 15) * 4
        elif n == 4 and w & 0xff07f == 0x12023:  # SW with rs1=sp
            reg = (w >> 20) & 31
            off = _signed(((w >> 25) << 5) | ((w >> 7) & 31), 12)
        else:
            raise Refused(f'ELF: expected native frame word save at {pc:#x}')
        need(remaining.pop(reg, None) == off, f'ELF: wrong native frame save at {pc:#x}: x{reg} at sp+{off}')
    need(not remaining, 'ELF: incomplete native frame saves')
    need(frame[-2][1:] in ((2, 0x4c81), (4, 0x00000c93)), 'ELF: defer adapter must set s9 to zero after saving it')
    pc, n, w = frame[-1]
    need(_jal(w.to_bytes(n, 'little'), pc, 0) == DEFER_SITE,
         'ELF: defer adapter must end with JAL x0 to rxp_defer_site')
    return pc


def _jcdelta(h):
    imm = ((h & 0x1000) >> 1) | ((h & 0x0800) >> 7) | ((h & 0x0600) >> 1) | ((h & 0x0100) << 2)
    imm |= ((h & 0x0080) >> 1) | ((h & 0x0040) << 1) | ((h & 0x0038) >> 2) | ((h & 4) << 3)
    return _signed(imm, 12)


def _linked_calls(insns, public_end, adapter, adapter_end, exit_pc):
    """Static JAL/C.J[AL], AUIPC+JALR, local branches and ABI returns only."""
    def in_public(pc):
        return ENTRY <= pc < public_end

    def in_adapter(pc):
        return adapter <= pc < adapter_end

    next_pc, jumps, lows = {}, {}, set()
    for pc, (n, w) in insns.items():
        op = w & 0x7f
        cj = w & 0xe003
        dst, rd, falls, indirect, head, branch = None, 0, True, None, pc, False
        if n == 4:
            if op == 0x6f:  # JAL
                rd = (w >> 7) & 31
                dst, falls = pc + _jdelta(w), rd != 0
            elif op == 0x63:  # B-type
                imm = ((w >> 31) << 12) | ((w & 0x80) << 4) | ((w >> 20) & 0x7e0) | ((w >> 7) & 0x1e)
                dst, branch = pc + _signed(imm, 13), True
            elif op == 0x67:  # JALR
                need(w & 0x7000 == 0, f'ELF: invalid JALR at {pc:#x}')
                indirect = (w >> 7) & 31, (w >> 15) & 31, _signed(w >> 20, 12)
            elif op == 0x73:
                raise Refused(f'ELF: system transfer/instruction at {pc:#x}')
        elif cj in (0x2001, 0xa001):  # C.JAL (RV32) / C.J
            rd = int(cj == 0x2001)
            dst, falls = pc + _jcdelta(w), rd != 0
        elif cj in (0xc001, 0xe001):  # C.BEQZ / C.BNEZ
            imm = ((w & 0x1000) >> 4) | ((w & 0xc00) >> 7) | ((w & 0x60) << 1)
            imm |= ((w & 0x18) >> 2) | ((w & 4) << 3)
            dst, branch = pc + _signed(imm, 9), True
        elif w & 0xe07f == 0x8002:  # C.JR / C.JALR; rs1=0 is not accepted
            indirect = (w >> 12) & 1, (w >> 7) & 31, 0
        if indirect is not None:
            rd, rs1, imm = indirect
            width, a = insns.get(pc - 4, (0, 0))
            if width == 4 and (a & 0x7f) == 0x17 and rs1 and (a >> 7) & 31 == rs1:
                head = pc - 4
                dst = (head + _signed(a & 0xfffff000, 32) + imm) & U32
                need(dst % 2 == 0, f'ELF: noncanonical AUIPC/JALR target at {head:#x}')
                lows.add(pc)
                falls = rd != 0
            else:
                need(indirect == (0, 1, 0), f'ELF: unbound indirect transfer at {pc:#x}')
                falls = False  # ret
        need(rd in (0, 1), f'ELF: unexpected link register at {pc:#x}')
        next_pc[pc] = pc + n if falls else None
        if dst is not None:
            jumps[pc] = dst & U32, rd, head, branch

    local, ingress, externals = {}, {}, {}
    by_addr = {addr: name for name, addr in HELPERS.items()}
    for pc, (dst, rd, head, branch) in jumps.items():
        need(dst not in lows, f'ELF: transfer into AUIPC/JALR suffix at {dst:#x}')
        if dst in insns:
            if in_adapter(dst):
                need(dst == adapter and not branch, f'ELF: invalid transfer into defer adapter at {dst:#x}')
                ingress[pc] = head
            need(not (branch and in_public(pc)) or in_public(dst), 'ELF: branch outside rxp_consume extent')
            local[pc] = dst
        elif pc == exit_pc:
            # Exact JAL x0 bytes/target were checked in the adapter.
            continue
        else:
            need(rd == 1 and dst in by_addr, f'ELF: unbound direct transfer {head:#x} -> {dst:#x}')
            externals[pc] = by_addr[dst], head

    # Follow both conditional arms and assume link calls can return. This is
    # syntactic reachability only; it does not establish a return or a status.
    todo, seen, entries = [ENTRY], set(), []
    calls = {name: [] for name in HELPERS}
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        need(pc in next_pc, f'ELF: reachable fallthrough outside .rx_primary at {pc:#x}')
        need(insns[pc] != (2, 0), f'ELF: reachable zero-fill parcel at {pc:#x}')
        seen.add(pc)
        nxt = next_pc[pc]
        if nxt is not None:
            need(in_adapter(pc) or not in_adapter(nxt), 'ELF: reachable fallthrough into defer adapter')
            need(not in_public(pc) or in_public(nxt), 'ELF: reachable fallthrough outside rxp_consume extent')
            todo.append(nxt)
        if pc in local:
            todo.append(local[pc])
        if pc in ingress:
            entries.append(ingress[pc])
        if pc in externals:
            name, head = externals[pc]
            calls[name].append(head)
    for name, sites in calls.items():
        need(bool(sites), f'ELF: no reachable call bound to {name}')
        sites.sort()
    need(entries and exit_pc in seen, 'ELF: no reachable call or tail to rxp_selected_defer0')
    return calls, sorted(entries)


def _linked(blob):
    e = ELFFile(BytesIO(blob))
    need((e.elfclass, e.little_endian, e['e_machine'], e['e_type'], e['e_entry']) ==
         (32, True, 'EM_RISCV', 'ET_EXEC', ENTRY) and e['e_flags'] in (0, 1),
         'ELF: expected little-endian RV32 ILP32 executable at the primary entry')
    sections = list(e.iter_sections())
    dynamic = {'SHT_REL', 'SHT_RELA', 'SHT_RELR', 19, 'SHT_DYNAMIC', 'SHT_DYNSYM'}
    need(not any(s['sh_size'] and s['sh_type'] in dynamic for s in sections) and
         not any(p['p_type'] in ('PT_DYNAMIC', 'PT_INTERP') for p in e.iter_segments()),
         'ELF: relocations or dynamic binding')
    alloc = [(i, s) for i, s in enumerate(sections) if s['sh_flags'] & 2 and s['sh_size']]
    need(len(alloc) == 1, 'ELF: expected exactly one nonempty allocated section')
    idx, sec = alloc[0]
    need((sec.name, sec['sh_type'], sec['sh_flags'], sec['sh_addr']) ==
         (SECTION, 'SHT_PROGBITS', 6, ENTRY) and sum(s.name == SECTION for s in sections) == 1,
         'ELF: wrong .rx_primary section')
    size = sec['sh_size']
    need(0 < size <= LIMIT - ENTRY and size % 2 == 0, 'ELF: .rx_primary extent')
    need(sec['sh_offset'] + size <= len(blob), 'ELF: truncated .rx_primary')
    body = sec.data()
    need(len(body) == size, 'ELF: truncated .rx_primary')
    insns = _parcels(body, e['e_flags'] & 1)

    tables = [s for s in sections if s.name == '.symtab' or s['sh_type'] == 'SHT_SYMTAB']
    need(len(tables) == 1 and (tables[0].name, tables[0]['sh_type']) == ('.symtab', 'SHT_SYMTAB'),
         'ELF: expected one .symtab')
    names = {}
    for i, sym in enumerate(tables[0].iter_symbols()):
        if i == 0 and not sym.name and sym['st_shndx'] == 'SHN_UNDEF':
            continue  # ELF null symbol
        need(sym['st_shndx'] != 'SHN_UNDEF', f'ELF: undefined symbol {sym.name!r}')
        names.setdefault(sym.name, []).append(sym)

    def one(name):
        found = names.get(name, ())
        need(len(found) == 1, f'ELF: expected one {name} symbol')
        return found[0]

    def boundary(pc):
        return pc in insns or pc == ENTRY + size

    pub = one(PUBLIC)
    value, length = pub['st_value'], pub['st_size']
    need((pub['st_shndx'], pub['st_info']['type'], pub['st_info']['bind'], pub['st_other']['visibility']) ==
         (idx, 'STT_FUNC', 'STB_GLOBAL', 'STV_DEFAULT') and value == ENTRY and length > 0 and
         boundary(value + length), 'ELF: invalid public rxp_consume extent')
    fn = one(ADAPTER)
    adapter, adapter_bytes = fn['st_value'], fn['st_size']
    # Local to this text section, not an absolute symbol. The separate
    # assembly TU may expose it as a global or the linker may localize it.
    need((fn['st_shndx'], fn['st_info']['type']) == (idx, 'STT_FUNC') and
         fn['st_info']['bind'] in ('STB_LOCAL', 'STB_GLOBAL') and
         fn['st_other']['visibility'] in ('STV_DEFAULT', 'STV_HIDDEN') and
         adapter >= value + length and adapter in insns and adapter_bytes > 0 and
         boundary(adapter + adapter_bytes), 'ELF: invalid defer adapter extent or binding')
    absolute = {**HELPERS, DEFER_NAME: DEFER_SITE}
    for name, addr in absolute.items():
        sym = one(name)
        need((sym['st_shndx'], sym['st_value']) == ('SHN_ABS', addr), f'ELF: wrong helper binding {name}')
    exit_pc = _check_adapter(insns, adapter, adapter + adapter_bytes)
    calls, entries = _linked_calls(insns, value + length, adapter, adapter + adapter_bytes, exit_pc)
    defer = dict(adapter=adapter, adapter_bytes=adapter_bytes, entry_sites=entries, exit_jal=exit_pc,
                 native_site=DEFER_SITE, tail=SELECTED_TAIL, tail_bytes=TAIL_BYTES.hex(),
                 lane0_epilogue=EPILOGUE, other_fallback=FALLBACK, lane1_bypass=LANE1_FAILURE)
    return body, {PUBLIC: value, ADAPTER: adapter, **absolute}, length, calls, defer


def verify(stage_raw: Pair, primary_raw: Pair, primary_elf: bytes | str | Path, selected_manifest: dict,
           *, expected_elf_sha256: str | None = None) -> dict:
    """Return a raw-only audit, or raise Refused. Trust ELF/map from outside the proposal."""
    pc, pd = _pair(stage_raw, 'stage')
    parent_id = _stage(pc, pd)
    code, data = _pair(primary_raw, 'primary')
    need(len(code) == len(pc) and len(data) == len(pd), 'primary: raw extent differs from stage')
    try:
        blob = primary_elf if type(primary_elf) is bytes else Path(primary_elf).read_bytes()
        elf_id = sha256(blob).hexdigest()
        need(expected_elf_sha256 is None or
             (isinstance(expected_elf_sha256, str) and elf_id == expected_elf_sha256.lower()),
             'ELF: independent reference pin mismatch')
        body, symbols, public_bytes, calls, defer = _linked(blob)
    except Refused:
        raise
    except Exception as exc:
        raise Refused(f'ELF: unreadable reference: {exc}') from exc

    site, start = SITE - CODE, ENTRY - CODE
    end = start + len(body)
    need(site + 4 <= start < end <= len(pc) and CODE + end <= LIMIT, 'placement: outside raw CODE or ceiling')
    for lo, hi in (*PRIOR_TEXT, *_occupied(selected_manifest)):
        need(CODE + end <= lo or hi <= ENTRY, f'placement: overlaps [{lo:#x}, {hi:#x})')
    need(pc[start:end] == bytes(len(body)), 'placement: stage extent is not untouched zero fill')

    jump = code[site:site + 4]
    need(_jal(jump, SITE, 0) == ENTRY, 'hook: expected one JAL x0 from 0x8400a3f6 to 0x84055200')
    need(code[start:end] == body, 'primary: CODE body differs from reference ELF')
    need(code[:site] == pc[:site] and code[site + 4:start] == pc[site + 4:start] and code[end:] == pc[end:],
         'primary: off-scope CODE delta')
    need(data[:HASH_LO] == pd[:HASH_LO] and data[HASH_HI:] == pd[HASH_HI:], 'primary: off-scope DATA delta')
    code_hash = sha256(code)
    need(data[HASH_LO:HASH_HI] == code_hash.digest(), 'primary: embedded CODE digest mismatch')

    return dict(verdict='exact experimental raw delta', scope='raw only', production_selected=False,
                parent=dict(zip(('code', 'data'), parent_id)), code=code_hash.hexdigest(),
                data=sha256(data).hexdigest(), code_bytes=len(code), data_bytes=len(data),
                site=SITE, entry=ENTRY, placement=[ENTRY, CODE + end], ceiling=LIMIT, hook=jump.hex(),
                hook_preimage=PREIMAGE.hex(), elf=elf_id, section=SECTION, body_bytes=len(body),
                body_sha256=sha256(body).hexdigest(), symbols=symbols, public_bytes=public_bytes,
                helper_call_sites=calls, selected_defer=defer, data_code_digest_offsets=[HASH_LO, HASH_HI],
                preserved=dict(primary_callers=CALLERS, reader_hook=0x8400c284, reader_text=READER_TEXT,
                               stage_hook=STAGE_HOOK, stage_text=STAGE_TEXT, stage_resume=STAGE_RESUME,
                               core3_gates=list(GATES), scheduler=HELPERS['rxp_publish'], free=HELPERS['rxp_free']))


def read_pair(directory):
    root = Path(directory)
    return (root / 'CODE.bin').read_bytes(), (root / 'DATA.bin').read_bytes()


def read_manifest(path):
    def unique(pairs):
        out = dict(pairs)
        need(len(out) == len(pairs), 'placement: duplicate selected manifest key')
        return out

    return json.loads(Path(path).read_text(encoding='utf-8'), object_pairs_hook=unique)


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--stage', required=True, help='pinned stage raw CODE.bin/DATA.bin directory')
    cli.add_argument('--primary', required=True, help='proposed primary raw CODE.bin/DATA.bin directory')
    cli.add_argument('--primary-elf', required=True, help='independent trusted compiler ELF')
    cli.add_argument('--selected-manifest', required=True, help='trusted selected reservation manifest.json')
    cli.add_argument('--elf-sha256', help='optional out-of-band reference ELF SHA-256')
    args = cli.parse_args(argv)
    try:
        report = verify(read_pair(args.stage), read_pair(args.primary), args.primary_elf,
                        read_manifest(args.selected_manifest), expected_elf_sha256=args.elf_sha256)
    except (OSError, ValueError) as exc:
        print(f'primary-delta: refused: {exc}', file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

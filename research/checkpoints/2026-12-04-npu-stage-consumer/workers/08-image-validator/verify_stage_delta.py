#!/usr/bin/env python3
"""Read-only audit of the pinned reader raw pair -> staging consumer delta.

Requires pyelftools. The ELF and selected reservation map are trusted reference
inputs, not files declared by the candidate. No builder, receipt or loader calls.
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
SITE, ENTRY, RESUME, LIMIT = 0x8400e51e, 0x84054b00, 0x8400e636, 0x84056000
READER_ID = (
    'c01c1eb471632fbdee86dab5ebaa1798ea7e715cdd651a4d3c19444c73e1d0a8',
    'd4e77ba1817728f46aaaa298d3210498ff943e16a10e7c53e8b5b86c2cf324bd',
)
READER_TEXT = (0x84054400, 0x84054400 + 1654)
PRIOR_TEXT = ((0x8405403c, 0x8405403c + 308), (0x84054200, 0x84054200 + 358), READER_TEXT)
ABS = dict(rxs_publish=0x8400f8be, rxs_free=0x84004d0e, rxs_worker_tail=RESUME)
FUNCS = ('w1700k_stage_enter', 'rxs_consume', 'rxs_gather', 'rxs_attempt', 'rxs_retire', 'rxs_delay')
DESC, TAG_OFFSET = 0x6400, 0x3f000
HASH_LO, HASH_HI = DESC + 64, DESC + 96
TAG = pack('<8I', 0x32504e57, 2, 32, 0x7996, DESC, 128, 1, 0)
SLOTS = ((0x6300, 48), (0x6380, 20), (0x63a0, 8))


class Refused(ValueError):
    """The inputs did not establish the exact raw delta."""


def need(ok, reason):
    if not ok:
        raise Refused(reason)


def _raw(pair, label):
    need(type(pair) is tuple and len(pair) == 2 and all(type(x) is bytes for x in pair),
         f'{label}: expected (CODE bytes, DATA bytes)')
    code, data = pair
    need(TAG_OFFSET + len(TAG) <= len(code) <= 0x200000, f'{label}: CODE length')
    need(code[TAG_OFFSET:TAG_OFFSET + len(TAG)] == TAG, f'{label}: CODE tag')
    need(len(data) == DESC + 128, f'{label}: DATA length')
    for off, size in SLOTS:
        need(data[off:off + size] == bytes(size), f'{label}: provisioned loader slot {SRAM + off:#x}')
    header = pack('<16I', 0x32504e57, 2, 128, 0x7996, 1, CODE, len(code), len(data), SRAM,
                  0x6300, 0x6380, 20, 0x63a0, 8, 256, DESC)
    code_id = sha256(code)
    need(data[DESC:] == header + code_id.digest() + sha256(data[:DESC]).digest(),
         f'{label}: raw descriptor mismatch')
    return code_id.hexdigest(), sha256(data).hexdigest()


def _occupied(manifest):
    layout = manifest.get('memory_layout') if isinstance(manifest, dict) else None
    need(isinstance(layout, dict) and 'occupied' in layout, 'placement: missing selected reservation map')
    for rows in (layout['occupied'], manifest.get('sections', [])):
        need(isinstance(rows, list), 'placement: invalid interval list')
        for row in rows:
            need(isinstance(row, dict), 'placement: invalid interval')
            lo, hi = row.get('start'), row.get('end')
            need(type(lo) is int and type(hi) is int and 0 <= lo < hi <= 1 << 32,
                 'placement: invalid interval bounds')
            yield lo, hi


def _signed(n, bits):
    sign = 1 << (bits - 1)
    return (n ^ sign) - sign


def _jal(raw, pc, rd):
    w = int.from_bytes(raw, 'little')
    if len(raw) != 4 or (w & 0xfff) != (0x6f | (rd << 7)):
        return None
    imm = ((w >> 31) << 20) | (((w >> 12) & 255) << 12) | (((w >> 20) & 1) << 11) | (((w >> 21) & 1023) << 1)
    return (pc + _signed(imm, 21)) & 0xffffffff


def _call(raw, pc):
    h = int.from_bytes(raw[:2], 'little')
    if len(raw) >= 2 and (h & 0xe003) == 0x2001:  # RV32 c.jal (relaxed)
        imm = ((h & 0x1000) >> 1) | ((h & 0x0800) >> 7) | ((h & 0x0600) >> 1) | ((h & 0x0100) << 2)
        imm |= ((h & 0x0080) >> 1) | ((h & 0x0040) << 1) | ((h & 0x0038) >> 2) | ((h & 4) << 3)
        return 2, pc + _signed(imm, 12)
    target = _jal(raw[:4], pc, 1)
    if target is not None:
        return 4, target
    a, j = (int.from_bytes(raw[i:i + 4], 'little') for i in (0, 4))
    if len(raw) >= 8 and (a & 0xfff) == 0x097 and (j & 0xfffff) == 0x080e7:
        # AUIPC ra; JALR ra,lo(ra). Require the canonical even linked target.
        return 8, (pc + _signed(a & 0xfffff000, 32) + _signed(j >> 20, 12)) & 0xffffffff
    return 0, None


def _bridge(raw, consume):
    off = 0

    def take(label, *encodings):
        nonlocal off
        for hex_bytes in encodings:
            inst = bytes.fromhex(hex_bytes)
            if raw.startswith(inst, off):
                off += len(inst)
                return
        raise Refused(f'ELF: bridge {label}')

    # Match entry.S, allowing its RV32C encodings. The only bridge store is at
    # old_sp - 4, not the caller's +0x30; the consume call has a 16-byte frame.
    take('stack allocation', '130101ff', '4111', '7d71')  # addi sp,sp,-16
    take('RA save', '23261100', '06c6')                  # sw ra,12(sp)
    call_pc = ENTRY + off
    n, target = _call(raw[off:], call_pc)
    need(target == consume, 'ELF: bridge call does not link to rxs_consume')
    off += n
    take('RA restore', '8320c100', 'b240')               # lw ra,12(sp)
    take('stack restore', '13010101', '4101', '4161')     # addi sp,sp,16
    tail_pc = ENTRY + off
    need(_jal(raw[off:], tail_pc, 0) == RESUME, 'ELF: bridge tail is not a terminal JAL x0 to e636')
    return dict(call_pc=call_pc, call_bytes=n, tail_pc=tail_pc, frame_bytes=16)


def _linked(blob):
    e = ELFFile(BytesIO(blob))
    need((e.elfclass, e.little_endian, e['e_machine'], e['e_type'], e['e_entry']) ==
         (32, True, 'EM_RISCV', 'ET_EXEC', ENTRY) and e['e_flags'] in (0, 1),
         'ELF: wrong RV32 ILP32 executable or entry')
    sections = list(e.iter_sections())
    need(not any(s['sh_size'] and s['sh_type'] in
                 ('SHT_REL', 'SHT_RELA', 'SHT_RELR', 19, 'SHT_DYNAMIC', 'SHT_DYNSYM') for s in sections),
         'ELF: unresolved relocations or dynamic metadata')
    alloc = [(i, s) for i, s in enumerate(sections) if s['sh_flags'] & 2 and s['sh_size']]
    need(len(alloc) == 1, 'ELF: expected exactly one nonempty allocated section')
    idx, sec = alloc[0]
    need((sec.name, sec['sh_type'], sec['sh_flags'], sec['sh_addr']) ==
         ('.rx_consumer', 'SHT_PROGBITS', 6, ENTRY) and sum(s.name == sec.name for s in sections) == 1,
         'ELF: wrong consumer section')
    size = sec['sh_size']
    need(0 < size <= LIMIT - ENTRY and size % 2 == 0, 'ELF: consumer section extent')
    need(sec['sh_offset'] + size <= len(blob), 'ELF: truncated consumer section')
    body = sec.data()
    need(len(body) == size, 'ELF: truncated consumer section')

    # RV32IMAC parcel edges, including alignment padding. This is not a
    # semantic disassembly of the C body.
    edges, off = {ENTRY}, 0
    while off < size:
        parcel = body[off] & 31
        need(parcel != 31, 'ELF: instruction parcel longer than 32 bits')
        off += 4 if (parcel & 3) == 3 else 2
        edges.add(ENTRY + off)
    need(off == size, 'ELF: split instruction parcel')

    tables = [s for s in sections if s.name == '.symtab' or s['sh_type'] == 'SHT_SYMTAB']
    need(len(tables) == 1 and (tables[0].name, tables[0]['sh_type']) == ('.symtab', 'SHT_SYMTAB'),
         'ELF: expected one .symtab')
    names = {}
    for s in tables[0].iter_symbols():
        if s.name:
            need(s['st_shndx'] != 'SHN_UNDEF', f'ELF: undefined symbol {s.name}')
            names.setdefault(s.name, []).append(s)

    def one(name):
        found = names.get(name, ())
        need(len(found) == 1, f'ELF: expected one symbol {name}')
        return found[0]

    extent = {}
    for name in FUNCS:
        s = one(name)
        a, b = s['st_value'], s['st_value'] + s['st_size']
        need(s['st_shndx'] == idx and s['st_info']['type'] == 'STT_FUNC' and a < b and a in edges and b in edges,
             f'ELF: invalid function extent {name}')
        extent[name] = (a, b)
    ordered = sorted(extent.values())
    need(all(a[1] <= b[0] for a, b in zip(ordered, ordered[1:])), 'ELF: overlapping ABI functions')
    for name, addr in ABS.items():
        s = one(name)
        need((s['st_shndx'], s['st_value']) == ('SHN_ABS', addr), f'ELF: wrong absolute {name}')
    a, b = extent['w1700k_stage_enter']
    need(a == ENTRY, 'ELF: wrong bridge entry symbol')
    bridge = _bridge(body[:b - ENTRY], extent['rxs_consume'][0])
    return body, {**{name: span[0] for name, span in extent.items()}, **ABS}, bridge


def verify(reader_raw: Pair, consumer_raw: Pair, stage_elf: bytes | str | Path, selected_manifest: dict,
           *, expected_elf_sha256: str | None = None) -> dict:
    """Return an exact raw-delta audit or raise Refused. `stage_elf` is the
    independently linked reference (bytes or path); an optional pin comes
    from a trusted source, never from the proposed pair or its receipt.
    """
    parent_id = _raw(reader_raw, 'reader')
    need(parent_id == READER_ID, 'reader: wrong pinned raw identity')
    child_id = _raw(consumer_raw, 'consumer')
    pc, pd = reader_raw
    code, data = consumer_raw
    need(len(code) == len(pc), 'consumer: CODE extent differs from reader')
    try:
        blob = stage_elf if type(stage_elf) is bytes else Path(stage_elf).read_bytes()
        elf_id = sha256(blob).hexdigest()
        need(expected_elf_sha256 is None or elf_id == expected_elf_sha256, 'ELF: reference pin mismatch')
        body, symbols, bridge = _linked(blob)
    except Refused:
        raise
    except Exception as exc:
        raise Refused(f'ELF: unreadable reference: {exc}') from exc

    site, start = SITE - CODE, ENTRY - CODE
    end = start + len(body)
    need(site + 4 <= start < end <= len(pc), 'placement: outside reader CODE')
    for lo, hi in (*PRIOR_TEXT, *_occupied(selected_manifest)):
        need(CODE + end <= lo or hi <= ENTRY, f'placement: overlaps [{lo:#x}, {hi:#x})')
    need(pc[start:end] == bytes(len(body)), 'placement: reader extent is not untouched zero fill')

    # Native AUIPC s6 at e51e and C.LWSP a5,0x30(sp) at e636, from the listing.
    before, jump = pc[site:site + 4], code[site:site + 4]
    need(before == bytes.fromhex('174b8fba') and pc[RESUME - CODE:RESUME - CODE + 2] == bytes.fromhex('c257'),
         'reader: unexpected native hook or continuation bytes')
    need(_jal(jump, SITE, 0) == ENTRY, 'hook: expected JAL x0 from e51e to 84054b00')
    need(code[start:end] == body, 'consumer: CODE body differs from reference ELF')
    need(code[:site] == pc[:site] and code[site + 4:start] == pc[site + 4:start] and code[end:] == pc[end:],
         'consumer: off-scope CODE delta')
    need(data[:HASH_LO] == pd[:HASH_LO] and data[HASH_HI:] == pd[HASH_HI:], 'consumer: off-scope DATA delta')
    service = (0x8400e4e0, 0x8400e4ea)
    primary_rx = (0x8400e500, 0x8400e510)
    for sites, target in ((service, 0x8400f638), (primary_rx, 0x8400a3f6)):
        for addr in sites:
            need(_jal(code[addr-CODE:addr-CODE+4], addr, 1) == target, 'reader: unexpected service call')
    return dict(verdict='exact experimental raw delta', parent=dict(zip(('code', 'data'), parent_id)),
                code=child_id[0], data=child_id[1], site=SITE, entry=ENTRY, resume=RESUME,
                hook=jump.hex(), hook_preimage=before.hex(), elf=elf_id, section='.rx_consumer',
                body_bytes=len(body), body_sha256=sha256(body).hexdigest(), symbols=symbols, bridge=bridge,
                code_bytes=len(code), data_bytes=len(data), data_code_digest_offsets=[HASH_LO, HASH_HI],
                preserved=dict(core3=[0x8400e440, 0x8400e4d4], tx_service=list(service), primary_rx=list(primary_rx),
                               reader_hook=0x8400c284, reader_text=READER_TEXT, enqueue=0x8400ac30,
                               scheduler=ABS['rxs_publish'], publish=[0x8400f5fe, 0x8405402c, 0x8400c96c, 0x84054000]))


def read_pair(directory):
    d = Path(directory)
    return (d / 'CODE.bin').read_bytes(), (d / 'DATA.bin').read_bytes()


def read_manifest(path):
    def unique(items):
        out = dict(items)
        need(len(out) == len(items), 'duplicate selected manifest key')
        return out
    return json.loads(Path(path).read_text(encoding='utf-8'), object_pairs_hook=unique)


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--reader', required=True, help='directory of pinned reader raw CODE.bin and DATA.bin')
    cli.add_argument('--consumer', required=True, help='directory of proposed consumer raw CODE.bin and DATA.bin')
    cli.add_argument('--stage-elf', required=True, help='independently linked stage.elf (trusted reference)')
    cli.add_argument('--selected-manifest', required=True, help='trusted selected manifest.json with reservation map')
    cli.add_argument('--elf-sha256', help='optional out-of-band reference ELF SHA-256')
    a = cli.parse_args(argv)
    try:
        proof = verify(read_pair(a.reader), read_pair(a.consumer), a.stage_elf, read_manifest(a.selected_manifest),
                       expected_elf_sha256=a.elf_sha256)
    except (OSError, ValueError) as exc:
        print(f'stage-delta: refused: {exc}', file=sys.stderr)
        return 1
    print(json.dumps(proof, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

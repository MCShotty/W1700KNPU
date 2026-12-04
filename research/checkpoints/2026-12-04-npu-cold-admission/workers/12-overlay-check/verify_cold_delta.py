#!/usr/bin/env python3
"""Read-only primary -> cold-prefix raw pair / ELF audit. Requires pyelftools."""
import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import re
from struct import pack
import sys

from elftools.elf.elffile import ELFFile

from cold_rv32 import ENTRY, REJOIN, STOCK, GATE, HELPERS, Refused, audit, jal_target, need, parcels

CODE, SRAM, LIMIT = 0x84000000, 0x3e900000, 0x84056000
PROLOGUE, SITE = 0x8400e330, 0x8400e336
POST, WRITE, START = 0x8400e37e, 0x8400e38a, 0x3e904708
# Encodings derived from the native instructions in s2 (not a candidate receipt).
PROLOGUE_BYTES = bytes.fromhex('4111 06c6 22c4')
POST_BYTES = bytes.fromhex('25e5 2244 b240 8547 17678fba 2321f738')
SECTION, BRIDGE, PREFIX = '.cold_prefix', 'w17_enter', 'w17_setup_prefix'
ABS = {**HELPERS, 'w17_rejoin': REJOIN}
# PRIMARY_PAIR.json build.code/data, NOT build.parent_code/data or loader.rows.parent.
PRIMARY_ID = (
    '9abef96dc13eb115d31989f3c363b54bae2d818941f16eb4724f204c7338e47b',
    '00cd54d81c44575e747e75cb3463fe179fd4ab29655f4346612353e7fb3b4cf0',
)
# Inherited overlay extents in addition to the selected reservation manifest.
PRIOR_TEXT = (
    (0x8405403c, 0x8405403c + 308), (0x84054200, 0x84054200 + 358),
    (0x84054400, 0x84054400 + 1654), (0x84054b00, 0x84054b00 + 896),
    (0x84055200, 0x84055200 + 460),
)
TAG_AT, DESC, DESC_SIZE = 0x3f000, 0x6400, 128
HASH_LO, HASH_HI = DESC + 64, DESC + 96
TAG = pack('<8I', 0x32504e57, 2, 32, 0x7996, DESC, DESC_SIZE, 1, 0)
RAW_SLOTS = ((0x6300, 48), (0x6380, 20), (0x63a0, 8))
Pair = tuple[bytes, bytes]


def pair(value, label):
    need(type(value) is tuple and len(value) == 2 and all(type(x) is bytes for x in value),
         f'{label}: expected (CODE bytes, DATA bytes)')
    return value


def at(code, addr, n=4):
    return code[addr-CODE:addr-CODE+n]


def wrapper(code, label):
    need(at(code, PROLOGUE, 6) == PROLOGUE_BYTES, f'{label}: original wrapper prologue differs')
    need(jal_target(at(code, REJOIN), REJOIN, 1) == GATE,
         f'{label}: e37a must retain the selected JAL ra to 0x84047000')
    need(at(code, POST, len(POST_BYTES)) == POST_BYTES,
         f'{label}: original post-gate branch/restore/start write differs')


def primary_identity(code, data):
    need(ENTRY - CODE < len(code) <= 0x200000 and len(data) == DESC + DESC_SIZE,
         'primary: wrong raw lengths')
    ch = sha256(code)
    identity = ch.hexdigest(), sha256(data).hexdigest()
    need(identity == PRIMARY_ID, 'primary: wrong exact raw pins (not selected, stage or live DATA)')
    need(code[TAG_AT:TAG_AT+len(TAG)] == TAG, 'primary: bad raw CODE tag')
    for off, count in RAW_SLOTS:
        need(data[off:off+count] == bytes(count), f'primary: nonzero raw slot at {off:#x}')
    header = pack('<16I', 0x32504e57, 2, DESC_SIZE, 0x7996, 1, CODE, len(code), len(data), SRAM,
                  0x6300, 0x6380, 20, 0x63a0, 8, 256, DESC)
    need(data[DESC:] == header + ch.digest() + sha256(data[:DESC]).digest(), 'primary: bad raw descriptor')
    wrapper(code, 'primary')
    need(jal_target(at(code, SITE), SITE, 1) == HELPERS['w17_first'],
         'primary: wrong displaced first instruction at e336')
    return identity


def blob(value):
    return value if type(value) is bytes else Path(value).read_bytes()


def check_pin(label, digest, expected):
    need(isinstance(expected, str) and re.fullmatch(r'[0-9a-fA-F]{64}', expected) is not None,
         f'{label}: expected an independently supplied SHA-256 pin')
    need(digest == expected.lower(), f'{label}: independent pin mismatch')


def reservations(value, expected):
    raw = blob(value)
    digest = sha256(raw).hexdigest()
    check_pin('placement manifest', digest, expected)

    def unique(items):
        d = dict(items)
        need(len(d) == len(items), 'placement: duplicate manifest key')
        return d

    try:
        obj = json.loads(raw, object_pairs_hook=unique)
    except (json.JSONDecodeError, UnicodeError) as exc:
        raise Refused(f'placement: invalid manifest: {exc}') from exc
    layout = obj.get('memory_layout') if isinstance(obj, dict) else None
    need(isinstance(layout, dict), 'placement: missing memory_layout')
    ranges = []
    for key, rows in (('memory_layout.occupied', layout.get('occupied')), ('sections', obj.get('sections'))):
        need(isinstance(rows, list) and rows, f'placement: missing/empty {key}')
        for i, row in enumerate(rows):
            label = f'{key}[{i}]'
            need(isinstance(row, dict), f'placement: invalid row {label}')
            lo, hi = row.get('start'), row.get('end')
            need(type(lo) is int and type(hi) is int and 0 <= lo < hi <= 1 << 32,
                 f'placement: invalid half-open interval {label}')
            ranges.append((label, lo, hi))
    return digest, ranges


def linked(raw):
    elf = ELFFile(BytesIO(raw))
    need((elf.elfclass, elf.little_endian, elf['e_machine'], elf['e_type'], elf['e_entry']) ==
         (32, True, 'EM_RISCV', 'ET_EXEC', ENTRY) and elf['e_flags'] in (0, 1),
         'ELF: expected little-endian linked RV32 ILP32 at 0x84055600')
    sections = list(elf.iter_sections())
    dynamic = {'SHT_REL', 'SHT_RELA', 'SHT_RELR', 19, 'SHT_DYNAMIC', 'SHT_DYNSYM'}
    need(not any(s['sh_size'] and (s['sh_type'] in dynamic or s.name.startswith(('.rel.', '.rela.', '.relr.')))
                 for s in sections) and not any(p['p_type'] in ('PT_DYNAMIC', 'PT_INTERP') for p in elf.iter_segments()),
         'ELF: relocations or dynamic binding')
    allocated = [(i, s) for i, s in enumerate(sections) if s['sh_size'] and s['sh_flags'] & 2]
    need(len(allocated) == 1, 'ELF: expected exactly one nonempty allocated section')
    idx, sec = allocated[0]
    need((sec.name, sec['sh_type'], sec['sh_flags'], sec['sh_addr']) == (SECTION, 'SHT_PROGBITS', 6, ENTRY)
         and sum(s.name == SECTION for s in sections) == 1, 'ELF: wrong .cold_prefix section')
    length = sec['sh_size']
    need(0 < length <= LIMIT - ENTRY and length % 2 == 0 and sec['sh_offset'] + length <= len(raw),
         'ELF: invalid .cold_prefix extent')
    body = sec.data()
    need(len(body) == length, 'ELF: truncated .cold_prefix')
    insns = parcels(body, ENTRY, elf['e_flags'] & 1)
    tables = [s for s in sections if s.name == '.symtab' or s['sh_type'] == 'SHT_SYMTAB']
    need(len(tables) == 1 and (tables[0].name, tables[0]['sh_type']) == ('.symtab', 'SHT_SYMTAB'),
         'ELF: expected one .symtab')
    symbols = {}
    for i, s in enumerate(tables[0].iter_symbols()):
        if i == 0 and not s.name and s['st_shndx'] == 'SHN_UNDEF':
            continue
        need(s['st_shndx'] not in ('SHN_UNDEF', 'SHN_COMMON'), f'ELF: unresolved symbol {s.name!r}')
        symbols.setdefault(s.name, []).append(s)

    def one(name):
        found = symbols.get(name, ())
        need(len(found) == 1, f'ELF: expected exactly one {name} symbol')
        return found[0]

    def function(name):
        s = one(name)
        lo, hi = s['st_value'], s['st_value'] + s['st_size']
        need((s['st_shndx'], s['st_info']['type']) == (idx, 'STT_FUNC') and
             s['st_info']['bind'] in ('STB_LOCAL', 'STB_GLOBAL') and
             lo in insns and lo < hi and (hi in insns or hi == ENTRY + length),
             f'ELF: invalid function extent or binding for {name}')
        return lo, hi

    bridge, prefix = function(BRIDGE), function(PREFIX)
    need(bridge[0] == ENTRY and bridge[1] <= prefix[0], 'ELF: bridge/prefix overlap or bad entry')
    for name, a in ABS.items():
        s = one(name)
        need((s['st_shndx'], s['st_value']) == ('SHN_ABS', a), f'ELF: wrong absolute binding for {name}')
    return body, insns, bridge, prefix


def verify(primary_raw: Pair, candidate_raw: Pair, cold_elf, selected_manifest, *,
           expected_manifest_sha256: str, expected_elf_sha256: str | None = None) -> dict:
    """Inputs are raw pairs and bytes or paths for ELF/map. Never build or load."""
    pc, pd = pair(primary_raw, 'primary')
    identity = primary_identity(pc, pd)
    code, data = pair(candidate_raw, 'candidate')
    need(len(code) == len(pc) and len(data) == len(pd), 'candidate: raw extent differs from primary')
    raw = blob(cold_elf)
    elf_id = sha256(raw).hexdigest()
    if expected_elf_sha256 is not None:
        check_pin('ELF', elf_id, expected_elf_sha256)
    try:
        body, insns, bridge, prefix = linked(raw)
    except Refused:
        raise
    except Exception as exc:
        raise Refused(f'ELF: unreadable: {exc}') from exc

    site, start = SITE - CODE, ENTRY - CODE
    end = start + len(body)
    need(site + 4 <= start < end <= len(pc) and CODE + end <= LIMIT,
         'placement: section outside raw CODE or ceiling')
    map_id, rows = reservations(selected_manifest, expected_manifest_sha256)
    for i, (lo, hi) in enumerate(PRIOR_TEXT):
        rows.append((f'inherited overlay[{i}]', lo, hi))
    for label, lo, hi in rows:
        need(CODE + end <= lo or hi <= ENTRY, f'placement: overlaps {label} [{lo:#x}, {hi:#x})')
    need(pc[start:end] == bytes(len(body)), 'placement: primary overlay window is not zero fill')

    wrapper(code, 'candidate')
    jump = code[site:site+4]
    need(jal_target(jump, SITE, 0) == ENTRY, 'hook: expected one JAL x0 e336 -> 0x84055600')
    need(code[start:end] == body, 'candidate: CODE overlay does not equal the ELF section')
    need(code[:site] == pc[:site] and code[site+4:start] == pc[site+4:start] and code[end:] == pc[end:],
         'candidate: off-scope CODE delta')
    need(data[:HASH_LO] == pd[:HASH_LO] and data[HASH_HI:] == pd[HASH_HI:], 'candidate: off-scope DATA delta')
    ch = sha256(code)
    need(data[HASH_LO:HASH_HI] == ch.digest(), 'candidate: embedded CODE digest mismatch')
    text = audit(insns, bridge, prefix)
    return dict(verdict='exact primary-to-cold raw delta; restricted static text checks',
                parent=dict(zip(('code', 'data'), identity)), code=ch.hexdigest(), data=sha256(data).hexdigest(),
                code_bytes=len(code), data_bytes=len(data), elf_sha256=elf_id, elf_pinned=expected_elf_sha256 is not None,
                selected_manifest_sha256=map_id, reservations_checked=len(rows), inherited_overlays=PRIOR_TEXT,
                code_ranges=[[SITE, SITE+4], [ENTRY, CODE+end]], ceiling=LIMIT,
                data_code_digest_offsets=[HASH_LO, HASH_HI], detour=jump.hex(), displaced=at(pc, SITE).hex(),
                section=SECTION, section_bytes=len(body), section_sha256=sha256(body).hexdigest(),
                bridge=bridge, prefix=prefix, absolute_symbols=ABS, text=text,
                preserved=dict(prologue=[PROLOGUE, SITE], selected_gate_jal=REJOIN, selected_gate_target=GATE,
                               stock_target_not_allowlisted=STOCK, post_gate_branch=POST,
                               start_write_pc=WRITE, start_word=START),
                scope='raw images and section bytes only; helpers opaque; no runtime or semantic equivalence claim')


def read_pair(path):
    path = Path(path)
    return (path / 'CODE.bin').read_bytes(), (path / 'DATA.bin').read_bytes()


def arguments(parser):
    parser.add_argument('--primary', required=True, help='pinned primary raw CODE.bin / DATA.bin directory')
    parser.add_argument('--candidate', required=True, help='candidate raw CODE.bin / DATA.bin directory')
    parser.add_argument('--cold-elf', required=True, help='linked ELF for the candidate section')
    parser.add_argument('--selected-manifest', required=True, help='trusted selected reservation manifest.json')
    parser.add_argument('--selected-manifest-sha256', required=True, help='independent pin of the selected manifest file')
    parser.add_argument('--elf-sha256', help='optional independent pin of the linked ELF')
    return parser


def main(argv=None):
    args = arguments(argparse.ArgumentParser(description=__doc__)).parse_args(argv)
    try:
        report = verify(read_pair(args.primary), read_pair(args.candidate), args.cold_elf, args.selected_manifest,
                        expected_manifest_sha256=args.selected_manifest_sha256, expected_elf_sha256=args.elf_sha256)
    except (OSError, ValueError) as exc:
        print(f'cold-delta: refused: {exc}', file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

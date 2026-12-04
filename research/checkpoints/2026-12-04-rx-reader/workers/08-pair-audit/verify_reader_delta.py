#!/usr/bin/env python3
"""Read-only verifier of the W1700K experimental ingress -> RX reader raw delta."""
import argparse
import json
from pathlib import Path
import sys

import npu_image as image  # trusted checkout's tools/npu_image.py

Pair = tuple[bytes, bytes]  # CODE, DATA (not loader-published)
SITE, ENTRY, MAX_SECTION = 0x8400C284, 0x84054400, 0x2000
ABI = {"rxr_enqueue": 0x8400AC30, "rxr_release": 0x84004D0E, "rxr_diagnostic": 0x840048F4}
DISCARD = bytes.fromhex("730025fc")  # sf.cdiscard.d.l1 a0
RETURNS = (bytes.fromhex("8280"), bytes.fromhex("67800000"))  # c.ret, ret
PRIOR_BODIES = ((0x8405403C, 0x8405403C + 308), (0x84054200, 0x84054200 + 358))
INGRESS_SHA256 = (
    "9600bf4891c75af91fadee07ecde6e3163f7cda22b0a8760b9e42a093ed3fc49",
    "8ab53f0410b9d96095ffcc26e74193a8f0f875cceb453e1e457f50556f16fcb2",
)
TX7_LOCK_SHA256 = "fcc181b2e143dc356b20aa516f3241e7c1846b90bb40655e498711649dd4d105"
OFF = image.DESCRIPTOR_OFFSET
HASH_LO, HASH_HI = OFF + 64, OFF + 96  # half-open DATA offsets


class Refused(ValueError):
    """Inputs do not establish the specified exact delta."""


def need(ok, reason):
    if not ok:
        raise Refused(reason)


def _raw(pair, label):
    need(type(pair) is tuple and len(pair) == 2 and all(type(x) is bytes for x in pair),
         f"{label}: expected (CODE bytes, DATA bytes)")
    code, data = pair
    tag = image.CODE_TAG_OFFSET
    tag_end = tag + len(image.CODE_TAG)
    need(tag_end <= len(code) <= image.CODE_LIMIT, f"{label}: wrong CODE length")
    need(code[tag:tag_end] == image.CODE_TAG, f"{label}: wrong CODE tag")
    need(len(data) == OFF + image.DESCRIPTOR_BYTES, f"{label}: wrong DATA length")
    for address, width in image.LOADER_SLOTS.items():
        lo = address - image.SRAM
        need(data[lo:lo + width] == bytes(width), f"{label}: provisioned loader slot {address:#x}")
    need(data[OFF:] == image.descriptor(code, data[:OFF]), f"{label}: raw descriptor mismatch")


def _occupied(manifest):
    need(isinstance(manifest, dict), "invalid selected manifest")
    layout = manifest.get("memory_layout")
    need(isinstance(layout, dict) and isinstance(layout.get("occupied"), list),
         "selected manifest lacks memory_layout.occupied")
    # Honor selected section ranges too, if present. Never substitute them for
    # the reservation map (which can include ranges not backed by sections).
    for rows in (layout["occupied"], manifest.get("sections", [])):
        need(isinstance(rows, list), "invalid selected interval list")
        for row in rows:
            need(isinstance(row, dict), "invalid selected interval")
            start, end = row.get("start"), row.get("end")
            need(type(start) is int and type(end) is int and 0 <= start < end <= (1 << 32),
                 "invalid selected interval")
            yield start, end


def _one_symbol(table, name):
    found = table.get_symbol_by_name(name) or []
    need(len(found) == 1, f"expected exactly one symbol {name}")
    return found[0]


def _linked_reader(path):
    elf = image.elf(path)  # RV32 LE RISC-V ET_EXEC, linked, no named undefined symbols
    sections = list(elf.iter_sections())
    need(not any(s['sh_type'] in ('SHT_REL', 'SHT_RELA') and s['sh_size'] for s in sections),
         "nonempty relocation section")
    alloc = [(i, s) for i, s in enumerate(sections) if s['sh_flags'] & 2 and s['sh_size']]
    need(len(alloc) == 1, "expected one nonempty allocated section")
    index, sec = alloc[0]
    need((sec.name, sec['sh_type'], sec['sh_flags'], sec['sh_addr']) ==
         ('.rx_reader', 'SHT_PROGBITS', 6, ENTRY) and
         sum(s.name == '.rx_reader' for s in sections) == 1, "wrong reader section")
    size = sec['sh_size']
    need(0 < size <= MAX_SECTION, "wrong reader section extent")
    body = sec.data()
    need(len(body) == size, "truncated reader section")
    tables = [s for s in sections if s.name == '.symtab']
    need(len(tables) == 1 and tables[0]['sh_type'] == 'SHT_SYMTAB', "wrong ELF symbol table")
    table = tables[0]

    def function(name):
        sym = _one_symbol(table, name)
        addr, size = sym['st_value'], sym['st_size']
        need(sym['st_shndx'] == index and sym['st_info']['type'] == 'STT_FUNC' and
             addr % 2 == size % 2 == 0 and ENTRY <= addr < addr + size <= ENTRY + len(body),
             f"invalid {name} function extent or binding")
        return addr, size

    addr, entry_size = function('w1700k_rx_read')
    need(addr == elf['e_entry'] == ENTRY, "wrong reader entry")
    discard, discard_size = function('rxr_discard')
    need(addr + entry_size <= discard, "overlapping reader entry and discard functions")
    offset = discard - ENTRY
    need(body[offset:offset + discard_size] in tuple(DISCARD + ret for ret in RETURNS),
         "wrong cache discard stub")
    for name, addr in ABI.items():
        sym = _one_symbol(table, name)
        need(sym['st_shndx'] == 'SHN_ABS' and sym['st_value'] == addr, f"wrong ABI absolute {name}")
    return body, dict(elf_sha256=image.sha(elf.stream.getvalue()), section=sec.name,
                      start=ENTRY, end=ENTRY + size, bytes=size, sha256=image.sha(body),
                      entry_function_bytes=entry_size, discard=discard, abi=ABI.copy())


def _jal_displacement(jump):
    w = int.from_bytes(jump, 'little')
    need(len(jump) == 4 and (w & 0xFFF) == 0x06F, "hook is not JAL x0")
    d = ((w >> 31) << 20) | (((w >> 12) & 255) << 12) | (((w >> 20) & 1) << 11) | (((w >> 21) & 1023) << 1)
    return d - (1 << 21) if d & (1 << 20) else d


def verify(parent: Pair, child: Pair, reader_elf: str | Path, selected_manifest: dict,
           *, lock_fingerprints: tuple[str, str] | None = None) -> dict:
    """Return a byte-level audit, or raise Refused. No builder or loader calls.

    The selected manifest and newly linked ELF are reference inputs, not
    supplied by the candidate. Optional lock fingerprints are (before, after).
    """
    need(lock_fingerprints is None or lock_fingerprints == (TX7_LOCK_SHA256, TX7_LOCK_SHA256),
         "lock fingerprints must both match the checked TX7 lock")
    _raw(parent, 'parent')
    pc, pd = parent
    parent_id = (image.sha(pc), image.sha(pd))
    need(parent_id == INGRESS_SHA256, "parent: wrong pinned ingress CODE/DATA identity")
    _raw(child, 'child')
    code, data = child
    need(len(code) == len(pc), "child CODE extent differs from parent")
    try:
        body, reader = _linked_reader(reader_elf)
    except Exception as exc:  # pyelftools and image.elf can fail in several ways
        raise Refused(f"reader ELF: {exc}") from exc

    site, start = SITE - image.CODE, ENTRY - image.CODE
    end = start + len(body)
    need(0 <= site < site + 4 <= start < end <= len(pc), "patch outside the CODE extent")
    for span in (*_occupied(selected_manifest), *PRIOR_BODIES):
        need(not image.overlaps((ENTRY, ENTRY + len(body)), span), f"occupied reader placement: {span!r}")
    need(pc[start:end] == bytes(len(body)), "parent reader placement is not zero")
    before, jump = pc[site:site + 4], code[site:site + 4]
    try:
        image.boundary(before, SITE)
    except ValueError as exc:
        raise Refused(f"parent hook: {exc}") from exc
    displacement = _jal_displacement(jump)
    need(SITE + displacement == ENTRY and jump == image.jal(SITE, ENTRY, rd=0),
         "hook has wrong JAL target or encoding")
    need(code[start:end] == body, "child reader bytes differ from ELF section")
    need(code[:site] == pc[:site] and code[site + 4:start] == pc[site + 4:start] and code[end:] == pc[end:],
         "unaccounted CODE delta outside hook and reader section")
    # Both complete descriptors were checked against their own pairs. With
    # equal length CODE, only the descriptor's CODE digest may now differ.
    need(data[:HASH_LO] == pd[:HASH_LO] and data[HASH_HI:] == pd[HASH_HI:],
         "unaccounted DATA delta outside descriptor CODE digest")

    return dict(verdict='exact experimental raw delta',
                parent=dict(code_sha256=parent_id[0], data_sha256=parent_id[1]),
                child=dict(code_sha256=image.sha(code), data_sha256=image.sha(data)),
                code_bytes=len(code), data_bytes=len(data), reader=reader,
                hook=dict(site=SITE, target=ENTRY, displacement=displacement, before=before.hex(), after=jump.hex()),
                data_code_digest_offsets=[HASH_LO, HASH_HI],
                changed_code_bytes=sum(a != b for a, b in zip(pc, code, strict=True)),
                changed_data_bytes=sum(a != b for a, b in zip(pd, data, strict=True)),
                lock_fingerprints=lock_fingerprints)


def _pair(folder):
    return (folder / 'CODE.bin').read_bytes(), (folder / 'DATA.bin').read_bytes()


def _unique_keys(items):
    result = dict(items)
    need(len(result) == len(items), "duplicate manifest key")
    return result


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--parent', required=True, type=Path, help='ingress raw CODE.bin/DATA.bin directory')
    cli.add_argument('--child', required=True, type=Path, help='reader raw CODE.bin/DATA.bin directory')
    cli.add_argument('--reader-elf', required=True, type=Path, help='newly linked reference reader.elf')
    cli.add_argument('--selected-manifest', required=True, type=Path, help='selected TX7 manifest.json, not a child manifest')
    cli.add_argument('--lock-fingerprints', nargs=2, metavar=('BEFORE', 'AFTER'), help='optional TX7 lock SHA-256s')
    a = cli.parse_args(argv)
    try:
        manifest = json.loads(a.selected_manifest.read_text(encoding='utf-8'), object_pairs_hook=_unique_keys)
        proof = verify(_pair(a.parent), _pair(a.child), a.reader_elf, manifest,
                       lock_fingerprints=None if a.lock_fingerprints is None else tuple(a.lock_fingerprints))
    except (OSError, ValueError) as exc:
        print(f'reader-delta: refused: {exc}', file=sys.stderr)
        return 1
    print(json.dumps(proof, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

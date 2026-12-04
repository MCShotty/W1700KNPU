"""Synthetic parser/mutation tests: python3 -m unittest -v test_primary_delta.

Requires verify_primary_delta and pyelftools, not firmware, a compiler or an
emulator. The byte fixtures are not runnable RX code. Only this suite
substitutes the pinned parent digests, to exercise later checks independently.
"""
from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from struct import pack, unpack_from
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import verify_primary_delta as v

BASE, SITE, ENTRY, LIMIT = 0x84000000, 0x8400a3f6, 0x84055200, 0x84056000
PUBLISH, FREE = 0x8400f8be, 0x84004d0e
DEFER, TAIL, EPILOGUE, FALLBACK = 0x8400a5b6, 0x840528bc, 0x8400a4fa, 0x8400a5ba
LANE1_BRANCH, LANE1_FAIL = 0x8400a5b2, 0x8400a5e4
TAIL_BYTES = bytes.fromhex('63940c006f70bbc383270d006f703bcf')
HOOK = bytes.fromhex('6fa0b460')
REAL_PIN = v.STAGE_ID
NOP, RET = bytes.fromhex('0100'), bytes.fromhex('8280')


def edit(raw, at, new):
    return raw[:at] + new + raw[at + len(new):]


def flip(raw, at):
    return edit(raw, at, bytes([raw[at] ^ 1]))


def jal(pc, target, rd=0):
    d = (target - pc) & 0x1fffff
    return pack('<I', 0x6f | rd << 7 | (d & 0x100000) << 11 | (d & 0x7fe) << 20 |
                (d & 0x800) << 9 | (d & 0xff000))


def auipc_jump(pc, target, rd=1, tmp=1):
    d = target - pc
    hi = (d + 2048) // 4096
    lo = d - hi * 4096
    return pack('<II', (hi & 0xfffff) << 12 | tmp << 7 | 0x17,
                (lo & 0xfff) << 20 | tmp << 15 | rd << 7 | 0x67)


# Syntactic transfers, not the C/ILP32 ABI. Publish, branch on a0 to the
# defer call, or call free and return. Defer call/ret and alignment follow.
FREE_OFF, RET_OFF, DEFER_OFF = 6, 14, 16
PUBLIC_BYTES, ADAPTER_OFF = 26, 28
ADAPTER = ENTRY + ADAPTER_OFF
PREFIX = jal(ENTRY, PUBLISH, 1) + b'\x11\xe5' + auipc_jump(ENTRY + FREE_OFF, FREE) + RET
# Same frame as native; store order need not match the stock prologue.
FRAME = bytes.fromhex('5d71 86c6 a2c4 a6c2 cac0 4ede 52dc 56da 5ad8 5ed6 62d4 66d2 6ad0 6ece 814c')
EXIT_OFF = ADAPTER_OFF + len(FRAME)
ADAPTER_BYTES = len(FRAME) + 4


def make_body(transfer=None, frame=FRAME):
    if transfer is None:
        transfer = auipc_jump(ENTRY + DEFER_OFF, ADAPTER)
    return (PREFIX + transfer + NOP * ((8 - len(transfer)) // 2) + RET + NOP + frame +
            jal(ADAPTER + len(frame), DEFER))


BODY = make_body()
OLD_BODY = bytes.fromhex('19c5') + jal(ENTRY + 2, PUBLISH, 1) + auipc_jump(ENTRY + 6, FREE) + RET
MAP = {'memory_layout': {'occupied': [{'start': ENTRY - 16, 'end': ENTRY}]},
       'sections': [{'start': ENTRY + len(BODY), 'end': ENTRY + len(BODY) + 16}]}


def data_for(code, payload=b'\x35\xa0' + bytes(0x63fe)):
    header = pack('<16I', 0x32504e57, 2, 128, 0x7996, 1, BASE, len(code), 0x6480, 0x3e900000,
                  0x6300, 0x6380, 20, 0x63a0, 8, 256, 0x6400)
    return payload + header + sha256(code).digest() + sha256(payload).digest()


def native_epilogue():
    def lwsp(rd, uimm):
        return pack('<H', 0x4002 | rd << 7 | (uimm & 0x20) << 7 | (uimm & 0x1c) << 2 | (uimm & 0xc0) >> 4)

    return (b''.join(lwsp(reg, 76 - 4 * i) for i, reg in enumerate((1, 8, 9, *range(18, 28))))
            + b'\x61\x61' + RET)


def stage_fixture():
    code = bytearray(LIMIT - BASE)
    for addr, inst in [(SITE, bytes.fromhex('5d7166d2')),
                       (EPILOGUE, native_epilogue()), (DEFER, bytes.fromhex('6f806430')),
                       (TAIL, TAIL_BYTES), (FALLBACK, bytes.fromhex('9387c706 d1b7')),
                       (LANE1_BRANCH, bytes.fromhex('6389bc03')),
                       (LANE1_FAIL, bytes.fromhex('83270b00 9387c706 59bf')),
                       (0x8400e500, jal(0x8400e500, SITE, 1)), (0x8400e510, jal(0x8400e510, SITE, 1)),
                       (0x8400e440, jal(0x8400e440, 0x84045ad0)), (0x8400e4d4, jal(0x8400e4d4, 0x84045bdc)),
                       (0x8400e51e, bytes.fromhex('6f60245e')),
                       (0x8403f000, pack('<8I', 0x32504e57, 2, 32, 0x7996, 0x6400, 128, 1, 0))]:
        at = addr - BASE
        code[at:at + len(inst)] = inst
    for at in (0xa3fa, 0xc284, 0x54400, 0x54b00, 0xe636, 0xf8be, 0x4d0e):
        code[at:at + 2] = NOP
    code = bytes(code)
    return code, data_for(code)


def candidate(parent_code, body=BODY, hook=HOOK):
    code = edit(edit(parent_code, SITE - BASE, hook), ENTRY - BASE, body)
    return code, data_for(code)


def ids(pair):
    return tuple(sha256(x).hexdigest() for x in pair)


def reference(body=BODY, *, extra=(1, 0), more=(), with_defer=True, public_bytes=PUBLIC_BYTES,
              adapter_bytes=ADAPTER_BYTES, adapter_info=0x12):
    """Construct a minimal ELF32 test fixture without calling a builder."""
    defs = [('rxp_consume', ENTRY, public_bytes, 0x12, 1), ('rxp_publish', PUBLISH, 0, 0x10, 0xfff1),
            ('rxp_free', FREE, 0, 0x10, 0xfff1)]
    if with_defer:
        defs += [('rxp_selected_defer0', ADAPTER, adapter_bytes, adapter_info, 1),
                 ('rxp_defer_site', DEFER, 0, 0x10, 0xfff1)]
    defs.extend(more)
    defs.sort(key=lambda d: d[3] >> 4 != 0)  # ELF locals precede globals
    nlocals = 1 + sum(info >> 4 == 0 for _, _, _, info, _ in defs)
    names = b'\0' + b''.join(n.encode() + b'\0' for n, *_ in defs)
    sym = bytes(16) + b''.join(pack('<IIIBBH', names.index(n.encode() + b'\0'), addr, size, info, 0, idx)
                              for n, addr, size, info, idx in defs)
    sections = b'\0.rx_primary\0.symtab\0.strtab\0.shstrtab\0.extra\0'
    text_at = 0x60
    sym_at = (text_at + len(body) + 3) & ~3
    names_at = sym_at + len(sym)
    sec_names_at = names_at + len(names)
    extra_at = (sec_names_at + len(sections) + 3) & ~3
    shoff = extra_at + 12
    blob = bytearray(shoff)
    blob[:52] = pack('<16sHHIIIIIHHHHHH', b'\x7fELF\x01\x01\x01', 2, 243, 1, ENTRY,
                     52, shoff, 1, 52, 32, 1, 40, 6, 4)
    blob[52:84] = pack('<8I', 1, text_at, ENTRY, ENTRY, len(body), len(body), 5, 4)
    for at, buf in [(text_at, body), (sym_at, sym), (names_at, names), (sec_names_at, sections)]:
        blob[at:at + len(buf)] = buf

    def sec(name, *fields):
        return pack('<10I', sections.index(name.encode() + b'\0'), *fields)

    kind, flags = extra
    rela = (2, 1, 4, 12) if kind == 4 else (0, 0, 4, 0)
    return (bytes(blob) + bytes(40) + sec('.rx_primary', 1, 6, ENTRY, text_at, len(body), 0, 0, 2, 0)
            + sec('.symtab', 2, 0, 0, sym_at, len(sym), 3, nlocals, 4, 16)
            + sec('.strtab', 3, 0, 0, names_at, len(names), 0, 0, 1, 0)
            + sec('.shstrtab', 3, 0, 0, sec_names_at, len(sections), 0, 0, 1, 0)
            + sec('.extra', kind, flags, 0, extra_at, 12, *rela))


class PrimaryDeltaTests(unittest.TestCase):
    def setUp(self):
        self.parent = stage_fixture()
        self.primary = candidate(self.parent[0])
        self.elf = reference()
        p = patch.object(v, 'STAGE_ID', ids(self.parent))
        p.start()
        self.addCleanup(p.stop)

    def verify(self, *, parent=None, primary=None, elf=None, manifest=MAP, **kwargs):
        return v.verify(self.parent if parent is None else parent, self.primary if primary is None else primary,
                        self.elf if elf is None else elf, manifest, **kwargs)

    def refuse(self, pattern, **kwargs):
        with self.assertRaisesRegex(v.Refused, pattern):
            self.verify(**kwargs)

    def matched(self, body, **elf_options):
        return dict(primary=candidate(self.parent[0], body), elf=reference(body, **elf_options))

    def test_exact_synthetic_delta_and_touching_reservations(self):
        row = self.verify(expected_elf_sha256=sha256(self.elf).hexdigest())
        self.assertEqual(row['scope'], 'raw only')
        self.assertFalse(row['production_selected'])
        self.assertEqual((row['code'], row['data']), ids(self.primary))
        self.assertEqual((row['hook'], row['section'], row['placement']),
                         (HOOK.hex(), '.rx_primary', [ENTRY, ENTRY + len(BODY)]))
        self.assertEqual(row['symbols'], dict(rxp_consume=ENTRY, rxp_publish=PUBLISH, rxp_free=FREE,
                                              rxp_selected_defer0=ADAPTER, rxp_defer_site=DEFER))
        self.assertEqual(row['helper_call_sites'], dict(rxp_publish=[ENTRY], rxp_free=[ENTRY + FREE_OFF]))
        self.assertEqual(row['data_code_digest_offsets'], [0x6440, 0x6460])
        self.assertEqual(row['selected_defer'], dict(adapter=ADAPTER, adapter_bytes=ADAPTER_BYTES,
                         entry_sites=[ENTRY + DEFER_OFF], exit_jal=ENTRY + EXIT_OFF,
                         native_site=DEFER, tail=TAIL, tail_bytes=TAIL_BYTES.hex(),
                         lane0_epilogue=EPILOGUE, other_fallback=FALLBACK, lane1_bypass=LANE1_FAIL))

    def test_pinned_raw_identity_not_candidate_supplied(self):
        with patch.object(v, 'STAGE_ID', REAL_PIN):
            self.refuse('wrong pinned raw identity')
        pc, pd = self.parent
        corrupted = flip(pc, 0x54400)
        self.refuse('wrong pinned raw identity', parent=(corrupted, data_for(corrupted)))
        self.refuse('wrong pinned raw identity', parent=(pc, data_for(pc, flip(pd[:0x6400], 0))))

    def test_selected_native_route_even_with_test_repins(self):
        for addr, inst, pattern in (
                (DEFER, bytes.fromhex('83270d00'), 'selected defer site'),  # stock load, not TX7
                (DEFER, jal(DEFER, TAIL, 1), 'selected defer site'),
                (DEFER, jal(DEFER, TAIL + 4), 'selected defer site'),
                (TAIL, bytes.fromhex('63840c00'), 'selected defer tail bytes'),  # inverted condition
                (TAIL + 4, jal(TAIL + 4, EPILOGUE + 2), 'selected defer tail bytes'),
                (TAIL + 8, bytes.fromhex('83270b00'), 'selected defer tail bytes'),
                (TAIL + 12, jal(TAIL + 12, LANE1_FAIL), 'selected defer tail bytes'),
                (EPILOGUE + 0x10, NOP, 'native defer epilogue'),
                (FALLBACK + 4, NOP, 'native defer fallback'),
                (LANE1_BRANCH, NOP * 2, 'native lane-1 failure route'),
                (LANE1_FAIL + 8, NOP, 'native lane-1 failure route')):
            with self.subTest(address=hex(addr), replacement=inst.hex()):
                changed = edit(self.parent[0], addr - BASE, inst)
                parent = changed, data_for(changed)
                with patch.object(v, 'STAGE_ID', ids(parent)):
                    self.refuse(pattern, parent=parent, primary=candidate(changed))

    def test_prologue_exact_no_link_hook_and_raw_lengths(self):
        for bad in (jal(SITE, ENTRY, 1), jal(SITE, ENTRY + 2), NOP * 2, bytes.fromhex('5d7166d2')):
            with self.subTest(hook=bad.hex()):
                self.refuse('expected one JAL x0', primary=candidate(self.parent[0], hook=bad))
        code, data = self.primary
        self.refuse('raw extent', primary=(code + b'\0', data_for(code + b'\0')))
        self.refuse('raw extent', primary=(code, data[:-1]))
        parent_code = flip(self.parent[0], SITE - BASE + 2)
        parent = parent_code, data_for(parent_code)
        with patch.object(v, 'STAGE_ID', ids(parent)):
            self.refuse('two-parcel public prologue', parent=parent)

    def test_resigned_code_cannot_change_existing_paths_or_trailing_cave(self):
        for addr in (0x8400a3fa, EPILOGUE, DEFER, FALLBACK, TAIL, LANE1_BRANCH, LANE1_FAIL,
                     0x8400e500, 0x8400e510, 0x8400e440, 0x8400e4d4, 0x8400c284,
                     0x84054400, 0x8400e51e, 0x84054b00, 0x8400e636, PUBLISH, FREE, 0x8405403c,
                     0x8403f000, ENTRY + len(BODY)):
            with self.subTest(addr=hex(addr)):
                changed = flip(self.primary[0], addr - BASE)
                self.refuse('off-scope CODE', primary=(changed, data_for(changed)))
        for offset in (1, ADAPTER_OFF + 2):
            changed = flip(self.primary[0], ENTRY - BASE + offset)
            self.refuse('body differs from reference ELF', primary=(changed, data_for(changed)))

    def test_data_off_scope_even_with_all_recomputed_hashes(self):
        code, data = self.primary
        for at in (0, 0x6300, 0x6380, 0x63a0):
            with self.subTest(payload_offset=hex(at)):
                self.refuse('off-scope DATA', primary=(code, data_for(code, flip(data[:0x6400], at))))
        for at in (0x6400, 0x643f, 0x6460, 0x647f):
            with self.subTest(descriptor_offset=hex(at)):
                self.refuse('off-scope DATA', primary=(code, flip(data, at)))
        self.refuse('embedded CODE digest mismatch', primary=(code, self.parent[1]))
        self.refuse('embedded CODE digest mismatch', primary=(code, flip(data, 0x645f)))
        self.refuse('expected one JAL x0', primary=(self.parent[0], data))

    def test_reservations_even_if_zero_filled(self):
        for reserved in ({'start': ENTRY - 2, 'end': ENTRY + 1},
                         {'start': ENTRY + len(BODY) - 1, 'end': ENTRY + len(BODY)},
                         {'start': ENTRY - 1, 'end': LIMIT}):
            for field in ('occupied', 'sections'):
                with self.subTest(field=field, reserved=reserved):
                    layout = {'memory_layout': {'occupied': []}, 'sections': []}
                    (layout['memory_layout'] if field == 'occupied' else layout)[field] = [reserved]
                    self.refuse('placement: overlaps', manifest=layout)
        for bad in (None, {}, {'memory_layout': {}}, {'memory_layout': {'occupied': {}}},
                    {'memory_layout': {'occupied': []}, 'sections': None},
                    *({'memory_layout': {'occupied': [row]}} for row in
                      (1, {}, {'start': False, 'end': 3}, {'start': ENTRY, 'end': ENTRY},
                       {'start': ENTRY, 'end': (1 << 32) + 1}))):
            with self.subTest(map=bad):
                self.refuse('placement: (missing|invalid)', manifest=bad)

    def test_parent_cave_and_ceiling(self):
        pc = flip(self.parent[0], ENTRY - BASE + 2)
        parent = pc, data_for(pc)
        with patch.object(v, 'STAGE_ID', ids(parent)):
            self.refuse('not untouched zero fill', parent=parent, primary=candidate(pc))
        body = BODY + NOP * ((LIMIT - ENTRY - len(BODY)) // 2)
        row = self.verify(**self.matched(body), manifest={'memory_layout': {'occupied': [{'start': LIMIT, 'end': LIMIT + 4}]}})
        self.assertEqual(row['placement'][1], LIMIT)
        self.refuse('ELF: .rx_primary extent', elf=reference(body + NOP))
        pc = self.parent[0][:ENTRY - BASE + len(BODY) - 1]
        parent = pc, data_for(pc)
        with patch.object(v, 'STAGE_ID', ids(parent)):
            self.refuse('placement: outside raw CODE', parent=parent, primary=parent)

    def test_wrong_reference_shape_or_pin(self):
        e = self.elf
        shoff, = unpack_from('<I', e, 32)
        for bad, pattern in ((b'not an ELF', 'unreadable'), (edit(e, 16, pack('<H', 1)), 'RV32 ILP32'),
                             (edit(e, 18, pack('<H', 62)), 'RV32 ILP32'),
                             (edit(e, 24, pack('<I', ENTRY + 2)), 'RV32 ILP32'),
                             (edit(e, 36, pack('<I', 3)), 'RV32 ILP32'),
                             (e.replace(b'.rx_primary\0', b'.rx_pr1mary\0'), 'wrong .rx_primary section'),
                             (edit(e, shoff + 40 + 8, pack('<I', 7)), 'wrong .rx_primary section'),
                             (reference(extra=(1, 2)), 'one nonempty allocated section'),
                             (reference(extra=(4, 0)), 'relocations'),
                             (reference(BODY + b'\x13\x00'), 'split instruction parcel')):
            with self.subTest(pattern=pattern):
                self.refuse(pattern, elf=bad)
        self.refuse('reference pin mismatch', expected_elf_sha256='0' * 64)

    def test_old_candidate_without_defer_rejected_despite_matching_elf(self):
        self.refuse('expected one rxp_selected_defer0',
                    **self.matched(OLD_BODY, with_defer=False, public_bytes=len(OLD_BODY)))

    def test_public_and_helper_symbols(self):
        e = self.elf
        shoff, = unpack_from('<I', e, 32)
        symoff, = unpack_from('<I', e, shoff + 2 * 40 + 16)
        pub, publish, free, fn, defer = (symoff + 16 * i for i in range(1, 6))
        for bad, pattern in ((edit(e, pub + 12, b'\x02'), 'invalid public'),
                             (edit(e, pub + 8, pack('<I', 2)), 'invalid public'),
                             (edit(e, pub + 8, pack('<I', ADAPTER_OFF + 2)), 'invalid defer adapter extent'),
                             (edit(e, fn + 4, pack('<I', ADAPTER + 1)), 'invalid defer adapter extent'),
                             (edit(e, fn + 8, pack('<I', ADAPTER_BYTES - 2)), 'invalid defer adapter extent'),
                             (edit(e, fn + 12, b'\x10'), 'invalid defer adapter extent'),
                             (edit(e, fn + 14, pack('<H', 0xfff1)), 'invalid defer adapter extent'),
                             (edit(e, publish + 4, pack('<I', PUBLISH + 2)), 'wrong helper binding rxp_publish'),
                             (edit(e, free + 14, pack('<H', 1)), 'wrong helper binding rxp_free'),
                             (edit(e, free + 14, pack('<H', 0)), 'undefined symbol'),
                             (edit(e, defer + 4, pack('<I', TAIL)), 'wrong helper binding rxp_defer_site'),
                             (edit(e, defer + 14, pack('<H', 1)), 'wrong helper binding rxp_defer_site'),
                             (edit(e, defer, pack('<I', 0)), 'expected one rxp_defer_site'),
                             (reference(more=(('other', 0, 0, 0x10, 0),)), 'undefined symbol'),
                             (reference(more=(('rxp_free', FREE, 0, 0x10, 0xfff1),)), 'expected one rxp_free'),
                             (reference(more=(('rxp_defer_site', DEFER, 0, 0x10, 0xfff1),)), 'expected one rxp_defer_site')):
            with self.subTest(pattern=pattern):
                self.refuse(pattern, elf=bad)

    def test_linked_call_and_tail_encodings(self):
        pc = ENTRY + DEFER_OFF
        for transfer in (auipc_jump(pc, ADAPTER), auipc_jump(pc, ADAPTER, rd=0, tmp=6),
                         jal(pc, ADAPTER, 1), jal(pc, ADAPTER, 0),
                         bytes.fromhex('3120'), bytes.fromhex('31a0')):  # c.jal/c.j +12
            with self.subTest(transfer=transfer.hex()):
                row = self.verify(**self.matched(make_body(transfer), adapter_info=0x02))
                self.assertEqual(row['selected_defer']['entry_sites'], [pc])

    def test_observes_uncompressed_frame_and_store_order(self):
        stores = [((off >> 5) << 25) | reg << 20 | 0x12023 | ((off & 31) << 7)
                  for reg, off in zip((1, 8, 9, *range(18, 28)), range(76, 27, -4))]
        frame = pack('<15I', 0xfb010113, *reversed(stores), 0x00000c93)
        body = make_body(frame=frame)
        row = self.verify(**self.matched(body, adapter_bytes=len(frame) + 4),
                          manifest={'memory_layout': {'occupied': []}})
        self.assertEqual(row['selected_defer']['exit_jal'], ADAPTER + len(frame))

    def test_adapter_requires_exact_frame_slots_zero_lane_and_real_site(self):
        for i in range(13):
            off = ADAPTER_OFF + 2 + i * 2
            word, = unpack_from('<H', BODY, off)
            # Flip an immediate bit in each of the 13 stores, not its opcode.
            with self.subTest(save=i):
                self.refuse('wrong native frame save', **self.matched(edit(BODY, off, pack('<H', word ^ 0x200))))
        ep = ENTRY + EXIT_OFF
        for off, inst, pattern in ((ADAPTER_OFF, bytes.fromhex('3971'), 'allocate 80 bytes'),
                                   (ADAPTER_OFF + 2, NOP, 'expected native frame word save'),
                                   (ADAPTER_OFF + 4, FRAME[2:4], 'wrong native frame save'),
                                   (EXIT_OFF - 2, bytes.fromhex('854c'), 'set s9 to zero'),
                                   (EXIT_OFF - 2, bytes.fromhex('0145'), 'set s9 to zero'),
                                   (EXIT_OFF, jal(ep, DEFER, 1), 'end with JAL x0'),
                                   (EXIT_OFF, jal(ep, TAIL), 'end with JAL x0'),
                                   (EXIT_OFF, jal(ep, EPILOGUE), 'end with JAL x0')):
            with self.subTest(offset=off, instruction=inst.hex()):
                self.refuse(pattern, **self.matched(edit(BODY, off, inst)))
        body = BODY[:EXIT_OFF] + auipc_jump(ep, DEFER, rd=0, tmp=6)
        self.refuse('wrong defer adapter instruction count', **self.matched(body, adapter_bytes=ADAPTER_BYTES + 4))

    def test_requires_reachable_call_or_tail_to_adapter_entry(self):
        pc = ENTRY + DEFER_OFF
        for body, pattern in ((make_body(NOP * 4), 'no reachable call or tail'),
                              (edit(BODY, 4, NOP), 'no reachable call or tail'),  # encoded call but dead
                              (make_body(jal(pc, ADAPTER + 2)), 'invalid transfer into defer adapter'),
                              (make_body(bytes.fromhex('63060000')), 'invalid transfer into defer adapter'),
                              (make_body(jal(pc, DEFER)), 'unbound direct transfer')):
            with self.subTest(pattern=pattern):
                self.refuse(pattern, **self.matched(body))
        fallthrough = edit(make_body(NOP * 4), PUBLIC_BYTES - 2, NOP)
        self.refuse('reachable fallthrough into defer adapter',
                    **self.matched(fallthrough, public_bytes=ADAPTER_OFF))
        self.refuse('branch outside rxp_consume', elf=reference(public_bytes=DEFER_OFF))

    def test_calls_checked_even_when_reference_and_candidate_agree(self):
        for body, pattern in ((edit(BODY, 0, jal(ENTRY, PUBLISH + 2, 1)), 'unbound direct transfer'),
                              (edit(BODY, 0, jal(ENTRY, PUBLISH)), 'unbound direct transfer'),
                              (edit(BODY, FREE_OFF, auipc_jump(ENTRY + FREE_OFF, FREE + 2)), 'unbound direct transfer'),
                              (edit(BODY, 0, jal(ENTRY, ENTRY + 2, 1)), 'unbound direct transfer'),
                              (edit(BODY, 0, jal(ENTRY, ENTRY + FREE_OFF + 4)), 'into AUIPC/JALR suffix'),
                              (edit(BODY, 0, b'\x13\x00\x00\x00'), 'no reachable call bound to rxp_publish'),
                              (edit(BODY, RET_OFF, b'\x02\x81'), 'unbound indirect transfer'),
                              (edit(BODY, PUBLIC_BYTES - 2, NOP), 'reachable fallthrough')):
            with self.subTest(pattern=pattern):
                self.refuse(pattern, **self.matched(body))

    def test_cli_read_only_and_refuses_ambiguous_manifest(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            for label, raw in [('stage', self.parent), ('primary', self.primary)]:
                d = root / label
                d.mkdir()
                for name, content in zip(('CODE.bin', 'DATA.bin'), raw):
                    (d / name).write_bytes(content)
            elf, manifest = root / 'reference.elf', root / 'manifest.json'
            elf.write_bytes(self.elf)
            manifest.write_text(json.dumps(MAP), encoding='utf-8')
            args = ['--stage', str(root / 'stage'), '--primary', str(root / 'primary'),
                    '--primary-elf', str(elf), '--selected-manifest', str(manifest)]

            def snapshot():
                return {p.relative_to(root): sha256(p.read_bytes()).digest() for p in root.rglob('*') if p.is_file()}

            def call():
                before = snapshot()
                out, err = StringIO(), StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    status = v.main(args)
                self.assertEqual(snapshot(), before)
                return status, out.getvalue(), err.getvalue()

            status, out, err = call()
            self.assertEqual((status, err), (0, ''))
            self.assertEqual(json.loads(out)['scope'], 'raw only')
            manifest.write_text('{"memory_layout":{"occupied":[],"occupied":[]}}', encoding='utf-8')
            status, out, err = call()
            self.assertEqual((status, out), (1, ''))
            self.assertIn('duplicate selected manifest key', err)


if __name__ == '__main__':
    unittest.main()

"""Hosted mutations of synthetic RV32 parcels, matched sections and raw views.

No firmware fixtures from the project and no toolchain, loader or device. A
private fixture pin set allows re-digested mutants to reach structural checks;
receipt/draft and public-pinning tests use the unmodified public verifier.
"""
from dataclasses import replace
from hashlib import sha256
import json
from struct import pack
import unittest

import six_call_audit as v


BASE, CODE_BYTES, DATA_BYTES = 0x84000000, 1099244, 25728
PFX, LEAF, RX, RX_END = 0x84055600, 0x84055800, 0x84055B00, 0x84055DB8
GETTER, GATE_PC, GATE_DST = 0x84005200, 0x8400E37A, 0x84047000
ANCHORS = (0x8400B92E, 0x8400BAB4)
FENCES = (0x84009FEC, 0x8400A040)  # fixture sites only, not native fence PC evidence
NOP, RET = pack('<H', 0x0001), pack('<H', 0x8082)
FENCE = pack('<I', 0x0FF0000F)
LAYOUT = {'.checked_base': (0x8400B928, 38), '.checked_slots': (0x8400BAAE, 40),
          '.cold_leaf': (LEAF, 536), '.cold_prefix': (PFX, 194), '.rx_startup': (RX, 696)}
FUNCTIONS = {
    '.checked_base': [('w19_b928', 0x8400B928, 38)],
    '.checked_slots': [('w19_baae', 0x8400BAAE, 40)],
    '.cold_prefix': [('w17_enter', PFX, 16), ('w17_setup', PFX + 16, 178)],
    '.cold_leaf': [('w18_l2_init', LEAF, 56), ('w18_tables_init', LEAF + 56, 230),
                   ('w18_aux_init', LEAF + 286, 250)],
    '.rx_startup': [('w19_id_ring_init', 0x84055B00, 70), ('w19_rx_setup_9fc8', 0x84055B46, 416),
                    ('w19_ring_lookup', 0x84055CE6, 108), ('w19_memfill', 0x84055D52, 102)],
}
RELINKS = (  # AUIPC PC, old address, final address, link, scratch
    (PFX + 0x3E, 0x8400FAB2, 0x84055CE6, 1, 1),
    (PFX + 0x72, 0x8400FAB2, 0x84055CE6, 1, 1),
    (PFX + 0x9E, 0x8400A3BC, 0x84055B00, 1, 1),
    (PFX + 0xAE, 0x84009FC8, 0x84055B46, 1, 1),
    (LEAF + 0x30, 0x840103AA, 0x84055D52, 0, 6),
    (LEAF + 0xD2, 0x8400B928, 0x8400B928, 1, 1),
    (LEAF + 0xFA, 0x8400BAAE, 0x8400BAAE, 1, 1),
)


def write(code, pc, payload):
    off = pc - BASE
    code[off:off + len(payload)] = payload


def edit(blob, off, value):
    return blob[:off] + value + blob[off + len(value):]


def at(code, pc, size):
    return code[pc - BASE:pc - BASE + size]


def scatter(d, fields):
    return sum(((d >> src) & 1) << dst for src, dst in fields)


def jal(pc, dst, rd=1):
    d = dst - pc
    assert -0x100000 <= d < 0x100000 and d % 2 == 0
    bits = [(20, 31), (11, 20), *[(i, i + 20) for i in range(1, 11)], *[(i, i) for i in range(12, 20)]]
    return pack('<I', scatter(d, bits) | rd << 7 | 0x6F)


def cj(d, link=False):
    bits = list(zip((11, 4, 9, 8, 10, 6, 7, 3, 2, 1, 5), range(12, 1, -1)))
    return pack('<H', scatter(d, bits) | (1 if link else 5) << 13 | 1)


def cb(d):
    bits = list(zip((8, 4, 3, 7, 6, 2, 1, 5), (12, 11, 10, 6, 5, 4, 3, 2)))
    return pack('<H', scatter(d, bits) | 0xE001)  # c.bnez s0


def pair(pc, dst, link=1, scratch=1, source=None):
    delta = dst - pc
    hi = (delta + 2048) // 4096
    lo = delta - hi * 4096
    return pack('<II', (hi % (1 << 20)) * 4096 + scratch * 128 + 0x17,
                (lo % (1 << 12)) * (1 << 20) + (scratch if source is None else source) * (1 << 15)
                + link * 128 + 0x67)


def json_bytes(x):
    return (json.dumps(x, sort_keys=True, indent=2) + '\n').encode()


def digest(b):
    return sha256(b).hexdigest()


def elf_of(fragments, *, extra_rela=False, adjust_symbol=None):
    """A compact ELF32 section file built from scratch, with a real symtab."""
    file = bytearray(52)
    rows = [bytes(40)]
    sn = bytearray(b'\0')
    st = bytearray(b'\0')
    syms = bytearray(16)

    def add(tab, s):
        n = len(tab)
        tab.extend(s.encode() + b'\0')
        return n

    def section(name, typ, flags, va, contents, link=0, info=0, align=1, entsz=0):
        file.extend(bytes(-len(file) % align))
        off = len(file)
        file.extend(contents)
        idx = len(rows)
        rows.append(pack('<10I', add(sn, name), typ, flags, va, off, len(contents), link, info, align, entsz))
        return idx

    for nm, (va, blob) in fragments.items():
        idx = section(nm, 1, 6, va, blob, align=2)
        for symbol, start, size in FUNCTIONS.get(nm, ()):
            if adjust_symbol and symbol == adjust_symbol[0]:
                start += adjust_symbol[1]
            syms.extend(pack('<IIIBBH', add(st, symbol), start, size, 0x12, 0, idx))
    section('.comment', 1, 0, 0, b'fixture\0')
    if extra_rela:
        section('.rela.rx_startup', 4, 0, 0, bytes(12), align=4, entsz=12)
    strings = section('.strtab', 3, 0, 0, st)
    section('.symtab', 2, 0, 0, syms, link=strings, info=1, align=4, entsz=16)
    # The section-name string table includes its own name before emission.
    self_name = add(sn, '.shstrtab')
    shstr = len(rows)
    rows.append(pack('<10I', self_name, 3, 0, 0, len(file), len(sn), 0, 0, 1, 0))
    file.extend(sn)
    file.extend(bytes(-len(file) % 4))
    shoff = len(file)
    file.extend(b''.join(rows))
    ident = b'\x7fELF\x01\x01\x01' + bytes(9)
    file[:52] = pack('<16sHHIIIIIHHHHHH', ident, 2, 243, 1, PFX, 0, shoff, 1, 52, 0, 0, 40, len(rows), shstr)
    return bytes(file)


def fragments(code):
    return {nm: (lo, at(code, lo, size)) for nm, (lo, size) in LAYOUT.items()}


def codes():
    a = bytearray(CODE_BYTES)
    for nm, (pc, size) in LAYOUT.items():
        if nm != '.rx_startup':
            write(a, pc, NOP * (size // 2))
    for pc in FENCES:
        write(a, pc, FENCE)
    write(a, GETTER, jal(GETTER, 0x8404EA04, 0))
    write(a, 0x8400A39A, jal(0x8400A39A, 0x8404EC00, 0))
    write(a, 0x8400E336, jal(0x8400E336, PFX, 0))
    write(a, GATE_PC, jal(GATE_PC, GATE_DST))
    write(a, PFX, jal(PFX, PFX + 16))
    write(a, PFX + 12, jal(PFX + 12, GATE_PC, 0))
    for off, dst in ((0x1E, LEAF), (0x2E, LEAF + 56), (0x62, 0x840048F4),
                     (0x96, 0x840048F4), (0xA6, LEAF + 286)):
        write(a, PFX + off, pair(PFX + off, dst))
    for pc in (PFX + 192, LEAF + 284, LEAF + 534, 0x8400BAD4):
        write(a, pc, RET)
    for pc in ANCHORS:
        write(a, pc, jal(pc, GETTER))
    write(a, 0x8400B94A, jal(0x8400B94A, 0x840048F4, 0))
    for pc, old, _, link, scratch in RELINKS:
        write(a, pc, pair(pc, old, link, scratch))

    b = bytearray(a)
    for pc, _, target, link, scratch in RELINKS:
        write(b, pc, pair(pc, target, link, scratch))
    write(b, RX, NOP * ((RX_END - RX) // 2))
    for _, pc, size in FUNCTIONS['.rx_startup']:
        write(b, pc + size - 2, RET)
    write(b, RX, cj(0x1E6, link=True))
    write(b, RX + 2, cb(6))
    write(b, RX + 4, cj(4))
    for off in (0x46, 0x52):
        write(b, RX + off, FENCE)
    write(b, RX + 0x4A, pack('<I', 0x000500E7))  # jalr ra,0(a0) -> unresolved
    return bytes(a), bytes(b)


MANIFEST = json_bytes({'sections': [{'start': 0x84000000, 'end': RX}],
                       'memory_layout': {'occupied': [{'start': RX_END, 'end': 0x84056000}]}})


def fixture(parent=None, child=None, *, elf=None, manifest=MANIFEST, parent_data=None, child_data=None):
    if parent is None or child is None:
        a, b = codes()
        parent = a if parent is None else parent
        child = b if child is None else child
    blob = elf_of(fragments(child)) if elf is None else elf
    raw_payload = b'\xA5' * DATA_BYTES
    if parent_data is None:
        parent_data = edit(raw_payload, 25664, sha256(parent).digest())
    if child_data is None:
        child_data = edit(raw_payload, 25664, sha256(child).digest())
    views = {'selected': (bytes(CODE_BYTES), b'\x01' * DATA_BYTES),
             'prior': v.LoaderView(parent, b'\x02' * DATA_BYTES), 'startup': (child, b'\x03' * DATA_BYTES)}
    p = replace(v._FINAL, parent_code=digest(parent), parent_data=digest(parent_data),
                parent_prefix=digest(at(parent, PFX, 194)), parent_leaf=digest(at(parent, LEAF, 536)),
                manifest=digest(manifest), child_code=digest(child), child_data=digest(child_data), elf=digest(blob),
                sections=tuple(digest(body) for _, body in fragments(child).values()),
                selected_code=digest(views['selected'][0]), selected_data=digest(bytes(DATA_BYTES)),
                selected_runtime=digest(views['selected'][1]), prior_runtime=digest(views['prior'].runtime_data),
                startup_runtime=digest(views['startup'][1]))
    inp = v.Inputs(v.RawView(parent, parent_data), v.RawView(child, child_data), blob, manifest, v._receipt_blob(p), views)
    return inp, p


class AuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.a, cls.b = codes()
        cls.inp, cls.p = fixture(cls.a, cls.b)

    def rejected(self, message, *, a=None, b=None, **kw):
        # Refresh raw descriptor digests, whole-image, section, ELF and receipt
        # pins and rebuild matching ELF unless a test intentionally overrides it.
        i, p = fixture(self.a if a is None else a, self.b if b is None else b, **kw)
        with self.assertRaisesRegex(v.VerificationError, message):
            v._verify(i, p)

    def test_final_shape_and_reports(self):
        rows = json.loads(self.inp.receipt)['build']['calls']
        out = v._verify(replace(self.inp, bindings=json_bytes(rows)), self.p)
        self.assertEqual(set(out['sections']), set(LAYOUT))
        self.assertEqual(out['new_section'], (0x84055B00, 0x84055DB8))
        self.assertEqual([(r['auipc'], r['old'], r['new'], r['link']) for r in out['relocations']],
                         [row[:4] for row in RELINKS[:5]])
        self.assertEqual([(r['auipc'], r['old'], r['new'], r['link']) for r in out['stationary_calls']],
                         [row[:4] for row in RELINKS[5:]])
        self.assertEqual(out['allowed_code_windows'], [(row[0], row[0] + 8) for row in RELINKS[:5]] + [(RX, RX_END)])
        self.assertEqual([(r['pc'], r['target'], r['return_pc'], r['rd']) for r in out['checked_anchors']],
                         [(pc, GETTER, pc + 4, 1) for pc in ANCHORS])
        self.assertEqual(out['gate'], dict(pc=GATE_PC, target=GATE_DST, rd=1))
        self.assertEqual(out['reservations_checked'], 2)  # touching endpoints is OK
        self.assertEqual(out['original_body_comparison_envelope'], (BASE, PFX))
        self.assertEqual(set(out['loader_views']), {'selected', 'prior', 'startup'})
        self.assertEqual(out['loader_views']['prior']['runtime_data_sha256'], self.p.prior_runtime)
        self.assertEqual(out['runtime'], 'memory identity only')
        self.assertEqual(out['promotion'], 'not performed')
        self.assertEqual(out['linked_rx_fence_pcs'], [RX + 0x46, RX + 0x52])
        inv = {row['transfer_pc']: row for row in out['child_transfers']}
        self.assertEqual((inv[RX]['form'], inv[RX]['target']), ('c.jal', 0x84055CE6))
        self.assertEqual((inv[RX + 2]['form'], inv[RX + 2]['target']), ('c.bnez', RX + 8))
        self.assertEqual((inv[RX + 0x4A]['status'], inv[RX + 0x4A]['kind'], inv[RX + 0x4A]['target']),
                         ('unresolved', 'indirect-call', None))
        self.assertEqual(inv[RX + 68]['status'], 'return-shape')
        self.assertEqual(out['proved_outgoing'], {RX: 0x84055CE6})

    def test_unauthorized_code_even_after_redigest(self):
        for name, pc in (
            ('allocator route', GETTER), ('stats route', 0x8400A39A), ('old lookup interior', 0x8400FAC2),
            ('old ID interior', 0x8400A3C6), ('old fill interior', 0x840103C0),
            ('original RX fence one', FENCES[0]), ('original RX fence two', FENCES[1]),
            ('gate body', GATE_DST), ('old inherited overlay', 0x84054042), ('unrelated end', BASE + CODE_BYTES - 1),
            ('prefix/leaf gap', PFX + 194), ('leaf/startup gap', RX - 1), ('unused high reservation', RX_END),
            ('bridge', PFX + 4), ('retained leaf interior', LEAF + 0xA0),
        ):
            with self.subTest(name=name):
                off = pc - BASE
                # Keep any decoded parcel in the bridge/leaf an ordinary one.
                self.rejected('outside five edit windows', b=edit(self.b, off, bytes([self.b[off] ^ 0x10])))
        for pc, dst, rd in ((GATE_PC, GATE_DST + 2, 1), (0x8400E336, PFX + 2, 0)):
            with self.subTest(pc=hex(pc)):
                self.rejected('wrong inherited JAL', b=edit(self.b, pc - BASE, jal(pc, dst, rd)))

    def test_retained_table_pair_is_not_an_edit_window(self):
        for pc, native, _, link, _ in RELINKS[5:]:
            with self.subTest(pc=hex(pc)):
                self.rejected('wrong old/new binding target', b=edit(self.b, pc - BASE, pair(pc, RX, link)))
                self.rejected('odd pre-mask', b=edit(self.b, pc - BASE, pair(pc, native + 1, link)))
                self.rejected('base register changed', b=edit(self.b, pc - BASE, pair(pc, native, link, 5)))

    def test_native_anchor_full_spans_and_real_link(self):
        for pc in ANCHORS:
            with self.subTest(pc=hex(pc)):
                ra = pc + 4
                # Unchanged ELF and a child mutation are refused, as is a
                # mutated child paired with a matching (re-digested) ELF.
                mutant = edit(self.b, ra - BASE, pack('<H', 0x0011))
                self.rejected('ELF/raw child section mismatch', b=mutant, elf=self.inp.elf)
                self.rejected('full native anchor changed', b=mutant)
                # Both images agree, but a JAL x0 creates no allocator RA.
                no_link = jal(pc, GETTER, 0)
                self.rejected('wrong genuine getter JAL/return site',
                              a=edit(self.a, pc - BASE, no_link), b=edit(self.b, pc - BASE, no_link))
                wrong_entry = jal(pc, GETTER + 2)
                self.rejected('wrong genuine getter JAL/return site',
                              a=edit(self.a, pc - BASE, wrong_entry), b=edit(self.b, pc - BASE, wrong_entry))
                moved = NOP + jal(pc + 2, GETTER)
                self.rejected('not a proved transfer', a=edit(self.a, pc - BASE, moved),
                              b=edit(self.b, pc - BASE, moved))

    def test_bad_retargets_shape_odd_alias_and_alternate_entry(self):
        pc, _, target, link, scratch = RELINKS[0]
        for expected, payload in (
            ('wrong old/new binding target', pair(pc, target + 2, link, scratch)),
            ('wrong AUIPC/JALR shape or link', pair(pc, target, 0, scratch)),
            ('wrong AUIPC/JALR shape or link', pair(pc, target, link, 5)),
            ('not a proved transfer', pair(pc, target, link, scratch, source=5)),
            ('odd pre-mask', pair(pc, target + 1, link, scratch)),
        ):
            with self.subTest(expected=expected, payload=payload.hex()):
                self.rejected(expected, b=edit(self.b, pc - BASE, payload))
        pc, _, target, _, scratch = RELINKS[4]
        self.rejected('wrong AUIPC/JALR shape or link', b=edit(self.b, pc - BASE, pair(pc, target, 1, scratch)))
        # The genuine byte pair is still present in each image, but a direct
        # edge (from an instruction head) can reach the JALR without the AUIPC.
        pc = RELINKS[0][0]
        at_pc = pc - 2
        self.rejected('alternate decoded entry', a=edit(self.a, at_pc - BASE, cj(6)),
                      b=edit(self.b, at_pc - BASE, cj(6)))

    def test_pair_bytes_inside_another_instruction_are_not_a_site(self):
        pc = RELINKS[0][0]
        # Make the low half of the real AUIPC the high half of an ADDI.
        # The eight original bytes still occur, but not at a decoded head.
        bad = edit(self.b, pc - 2 - BASE, pack('<H', 0x0013))
        self.assertEqual(at(bad, pc, 8), at(self.b, pc, 8))
        self.rejected('not a proved transfer', b=bad)

    def test_forged_or_expanded_binding_list(self):
        rows = json.loads(self.inp.receipt)['build']['calls']
        changed = [dict(r) for r in rows]
        changed[-1]['new'] = RX
        forged_pc = [dict(r) for r in rows]
        forged_pc[0]['auipc'] += 2
        wrong_type = [dict(r) for r in rows]
        wrong_type[0]['link'] = True  # Python equality alone would accept this
        for bogus in (rows + [dict(rows[0])], changed, forged_pc, wrong_type):
            with self.subTest(bogus=bogus):
                with self.assertRaisesRegex(v.VerificationError, 'call declarations'):
                    v._verify(replace(self.inp, bindings=bogus), self.p)
        forged_receipt = json.loads(v._receipt_blob(v._FINAL))
        forged_receipt['build']['calls'][-1]['new'] = RX
        forged_receipt['build']['allowed'] = [[GETTER, GETTER + 4]]
        bad = json_bytes(forged_receipt)
        with self.assertRaisesRegex(v.VerificationError, 'final PAIR receipt'):
            v.verify(replace(self.inp, receipt=bad), receipt_sha256=digest(bad))

    def test_old_loader_success_shape_is_not_final(self):
        # Old draft really had three occupied ELF sections and 808 new bytes;
        # simulate that ELF structure behind refreshed synthetic file pins.
        f = fragments(self.b)
        del f['.checked_base'], f['.checked_slots']
        f['.rx_startup'] = (RX, f['.rx_startup'][1] + NOP * 56)
        self.rejected('five final', elf=elf_of(f))
        # Size rejection is independent of simply counting anchor sections.
        f = fragments(self.b)
        f['.rx_startup'] = (RX, f['.rx_startup'][1] + NOP * 56)
        self.rejected('bad final section placement/size', elf=elf_of(f))
        draft = json.loads(v._receipt_blob(v._FINAL))
        draft['build']['code'] = '196a123fd30e105d0a56ddccedf2a56b03ba380cfc16cdc52d6dced4988913c6'
        draft['build']['sections']['.rx_startup']['bytes'] = 808
        draft['build'].pop('anchor_c_reference_only')
        self.assertTrue(draft['loader']['rows']['candidate']['checked_pair'])
        raw = json_bytes(draft)
        with self.assertRaisesRegex(v.VerificationError, 'final PAIR receipt'):
            v.verify(replace(self.inp, receipt=raw), receipt_sha256=digest(raw))

    def test_manifest_both_lists_and_exact_parent_zero(self):
        for which in ('sections', 'occupied'):
            obj = json.loads(MANIFEST)
            rows = obj['sections'] if which == 'sections' else obj['memory_layout']['occupied']
            rows.append({'start': RX_END - 1, 'end': RX_END})
            with self.subTest(which=which):
                self.rejected('overlaps manifest', manifest=json_bytes(obj))
        self.rejected('invalid reservation interval', manifest=b'{"sections":[{"start":true,"end":9}],'
                                                                 b'"memory_layout":{"occupied":[]}}')
        self.rejected('raw zero', a=edit(self.a, RX_END - 1 - BASE, b'\x01'))
        with self.assertRaisesRegex(v.VerificationError, 'selected manifest: SHA-256 mismatch'):
            v._verify(replace(self.inp, selected_manifest=MANIFEST + b' '), self.p)

    def test_complete_raw_data_scope_and_embedded_digests(self):
        for off in (0, 25663, 25696, DATA_BYTES - 1):
            with self.subTest(off=off):
                self.rejected('raw DATA outside CODE digest', child_data=edit(self.inp.child.data, off, b'\x01'))
        self.rejected('wrong embedded CODE digest', child_data=self.inp.parent.data)
        self.rejected('wrong embedded CODE digest', parent_data=self.inp.child.data)

    def test_whole_elf_and_symbol_scope(self):
        with self.assertRaisesRegex(v.VerificationError, 'final ELF: SHA-256 mismatch'):
            v._verify(replace(self.inp, elf=self.inp.elf + b'unallocated file tail'), self.p)
        self.rejected('relocations/dynamic', elf=elf_of(fragments(self.b), extra_rela=True))
        self.rejected('invalid function extent', elf=elf_of(fragments(self.b), adjust_symbol=('w19_ring_lookup', 2)))
        self.rejected('ELF section table: span out of bounds', elf=self.inp.elf[:-1])

    def test_loader_views_are_all_separate_from_raw(self):
        out = v._verify(replace(self.inp, loader_views=None), self.p)
        self.assertIsNone(out['loader_views'])
        self.assertEqual(out['runtime'], 'not assessed')
        views = dict(self.inp.loader_views)
        for name in tuple(views):
            with self.subTest(missing=name):
                with self.assertRaisesRegex(v.VerificationError, 'exactly selected, prior and startup'):
                    v._verify(replace(self.inp, loader_views={k: v for k, v in views.items() if k != name}), self.p)
        for slot, wrong, error in (('prior', (self.a, self.inp.parent.data), 'prior runtime DATA'),
                                   ('startup', (self.b, self.inp.child.data), 'startup runtime DATA'),
                                   ('startup', (self.a, views['startup'][1]), 'startup copied CODE'),
                                   ('selected', (views['selected'][0], views['prior'].runtime_data), 'selected runtime DATA')):
            with self.subTest(slot=slot, error=error):
                with self.assertRaisesRegex(v.VerificationError, error):
                    v._verify(replace(self.inp, loader_views=dict(views, **{slot: wrong})), self.p)
        with self.assertRaisesRegex(v.VerificationError, 'previous W18 receipt'):
            v._verify(replace(self.inp, previous_receipt=self.inp.receipt), self.p)

    def test_public_api_does_not_admit_fixture_pins(self):
        with self.assertRaisesRegex(v.VerificationError, 'final PAIR receipt'):
            v.verify(self.inp, receipt_sha256=digest(self.inp.receipt))
        with self.assertRaisesRegex(v.VerificationError, 'W18 CODE: SHA-256 mismatch'):
            v.verify_final(parent_code=self.a, parent_raw_data=self.inp.parent.data,
                           child_code=self.b, child_raw_data=self.inp.child.data,
                           elf=self.inp.elf, selected_manifest=MANIFEST, receipt=v._receipt_blob(v._FINAL),
                           loader_views=self.inp.loader_views)


class DecodeTests(unittest.TestCase):
    def decode_edge(self, blob, pc=0x102):
        return v._edge(pc, v._decode(blob, 0, pc), None)

    def test_direct_bits_signed_offsets_and_rv32_wrap(self):
        pc = 0x8ABC02
        for delta in (0xABCDE, -0x6AADE, -0x100000, 0xFFFFE):
            self.assertEqual(self.decode_edge(jal(pc, pc + delta, 5), pc).target, pc + delta)
        self.assertEqual(self.decode_edge(jal(0xFFFFFFFE, 0x100000012), 0xFFFFFFFE).target, 0x12)
        for delta in (-2048, -0x1BC, 0x29A, 2046):
            self.assertEqual(self.decode_edge(cj(delta), pc).target, pc + delta)
            e = self.decode_edge(cj(delta, link=True), pc)
            self.assertEqual((e.target, e.rd, e.end), (pc + delta, 1, pc + 2))
        for delta in (-256, -30, 0xB6, 254):
            self.assertEqual(self.decode_edge(cb(delta), pc).target, pc + delta)
        for delta in (-4096, 0x7AE, 4094):
            b = scatter(delta, [(12, 31), (11, 7), *[(i, i + 20) for i in range(5, 11)],
                                *[(i, i + 7) for i in range(1, 5)]])
            e = self.decode_edge(pack('<I', b | 0x1063), pc)
            self.assertEqual((e.form, e.target), ('branch', pc + delta))

    def test_paired_and_unresolved_transfers_and_bad_parcels(self):
        pc = 0x8405563E
        blob = pair(pc, 0x8400FAB2)
        first, second = (v._decode(blob, n, pc + n) for n in (0, 4))
        e = v._edge(pc + 4, second, first)
        self.assertEqual((e.site, e.target, e.premask, e.end, e.rd, e.rs1),
                         (pc, 0x8400FAB2, 0x8400FAB2, pc + 8, 1, 1))
        e = v._edge(pc + 4, second, None)
        self.assertIsNone(e.target)
        self.assertEqual(e.kind, 'indirect-call')
        self.assertEqual(self.decode_edge(RET).kind, 'return')
        self.assertEqual(self.decode_edge(pack('<H', 0x9282)).kind, 'indirect-call')
        self.assertEqual(self.decode_edge(pack('<H', 0x9002)).kind, 'system')
        for blob in (b'\x03', b'\x13\x00', b'\x1F\x00\x00\x00', pack('<I', 0x000090E7)):
            with self.subTest(blob=blob.hex()):
                with self.assertRaises(v.VerificationError):
                    v._decode(blob, 0, pc)


if __name__ == '__main__':
    unittest.main()

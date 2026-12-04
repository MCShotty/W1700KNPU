"""Hosted tests; all image bytes and fixture hashes are synthetic."""

from dataclasses import replace
from hashlib import sha256
import json
from struct import pack, unpack
import unittest

import linked_call_proof as v


# Made-up CODE mapping and body locations. Only the call PCs, targets, gate
# entry and other layout anchors are taken from the receipt contract.
BASE = 0x83f60000
FENCES = (v.RX_ENTRY + 2, v.RX_ENTRY + 0x34)
GATE_TAIL = v.GATE_ENTRY + 0x92
D0, D1 = v.CODE_DIGEST


def call(jalr, target):
    d = target - (jalr - 4)
    high = (d + 2048) // 4096
    low = d - high * 4096
    return pack("<II", (high % (1 << 20)) * 4096 + 0x97,
                (low % 4096) * (1 << 20) + 0x80e7)


def jal(pc, target):
    d = (target - pc) % (1 << 21)
    return pack("<I", ((d & 0x100000) << 11) | ((d & 0x7fe) << 20) |
                ((d & 0x800) << 9) | (d & 0xff000) | 0xef)


def put(buf, pc, data):
    i = pc - BASE
    assert 0 <= i <= len(buf) - len(data)
    buf[i:i + len(data)] = data


def patched(blob, pc, data):
    i = pc - BASE
    assert 0 <= i <= len(blob) - len(data)
    return blob[:i] + data + blob[i + len(data):]


def flip(blob, offset):
    return blob[:offset] + bytes([blob[offset] ^ 1]) + blob[offset + 1:]


def bind_data(raw, code):
    return raw[:D0] + sha256(code).digest() + raw[D1:]


def fixture():
    prefix = bytearray(v.CODE_BYTES)
    put(prefix, v.HOOK_PC, v.HOOK)
    put(prefix, v.GATE_JAL_PC, jal(v.GATE_JAL_PC, v.GATE_ENTRY))
    for pc in (v.OLD_FIRST, v.OLD_SECOND, v.OLD_AUX, v.GATE_ENTRY, GATE_TAIL):
        put(prefix, pc, b"\x13\x00\x00\x00" * 4)
    for pc in FENCES:
        put(prefix, pc, pack("<I", 0x0ff0000f))
    for _, pc, target in v.RETAINED_CALLS:
        put(prefix, pc - 4, call(pc, target))
    for _, pc, old, _, _, _ in v.REDIRECTS:
        put(prefix, pc - 4, call(pc, old))
    leaves = bytearray(prefix)
    for _, pc, _, _, new, _ in v.REDIRECTS:
        put(leaves, pc - 4, call(pc, new))
    put(leaves, v.LEAF, bytes((7 * i + 9) % 256 for i in range(v.LEAF_END - v.LEAF)))
    prefix, leaves = bytes(prefix), bytes(leaves)
    pd = bind_data(bytes(v.DATA_BYTES), prefix)
    ld = bind_data(pd, leaves)
    # Adjacent reservations exercise half-open boundary handling.
    manifest = json.dumps({
        "sections": [{"start": BASE, "end": v.PREFIX_END}],
        "memory_layout": {"occupied": [{"start": v.LEAF_END, "end": v.LIMIT}]},
    }).encode()
    return v.Inputs(prefix, leaves, pd, ld, manifest, b"P" + pd[1:], b"L" + ld[1:])


def fixture_pins(i):
    h = lambda b: sha256(b).hexdigest()
    prefix = slice(v.ENTRY - BASE, v.PREFIX_END - BASE)
    leaves = slice(v.LEAF - BASE, v.LEAF_END - BASE)
    return v._Pins(
        prefix_code=h(i.prefix_code), leaf_code=h(i.leaf_code),
        prefix_raw_data=h(i.prefix_raw_data), leaf_raw_data=h(i.leaf_raw_data),
        selected_manifest=h(i.selected_manifest), prefix_section=h(i.prefix_code[prefix]),
        relinked_prefix_section=h(i.leaf_code[prefix]), leaf_section=h(i.leaf_code[leaves]),
        prefix_published_data=h(i.prefix_published_data), leaf_published_data=h(i.leaf_published_data),
    )


class LinkedCallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.i = fixture()
        cls.pins = fixture_pins(cls.i)

    def leaf_code(self, code):
        return replace(self.i, leaf_code=code, leaf_raw_data=bind_data(self.i.leaf_raw_data, code))

    def reject_structure(self, inputs, reason):
        # Refresh synthetic identity pins, so these are not all mere full-file
        # SHA failures. No such pin customization exists in public verify().
        with self.assertRaisesRegex(v.VerificationError, reason):
            v._verify(inputs, fixture_pins(inputs))

    def test_fixture_decodes_three_real_pcs_and_expected_targets(self):
        report = v._verify(self.i, self.pins)
        sites = [(r['auipc'], r['jalr'], r['old_target'], r['new_target'])
                 for r in report['relocations']]
        self.assertEqual(sites, [
            (0x8405561e, 0x84055622, 0x8400d1a0, 0x84055800),
            (0x8405562e, 0x84055632, 0x8400d1d4, 0x84055838),
            (0x840556a6, 0x840556aa, 0x8400981c, 0x8405591e),
        ])
        self.assertEqual(report['code_base'], BASE)
        self.assertEqual(report['raw_data_code_digest_range'], (25664, 25696))
        self.assertEqual(report['published_data_identity'], 'verified')
        self.assertEqual(report['physical_readiness'], 'not assessed')
        self.assertFalse(report['receipt_production_selected'])

    def test_public_allowlist_does_not_accept_synthetic_pins(self):
        with self.assertRaisesRegex(v.VerificationError, "prefix CODE: SHA-256"):
            v.verify(self.i)

    def test_accidental_retarget_to_valid_but_wrong_leaf(self):
        pc = 0x84055622
        b = patched(self.i.leaf_code, pc - 4, call(pc, 0x84055838))
        self.reject_structure(self.leaf_code(b), "leaf w17_first: target")

    def test_partial_relocation_including_torn_auipc(self):
        pc = 0x84055622
        off = pc - 4 - BASE
        a, b = (x[off:off + 8] for x in (self.i.prefix_code, self.i.leaf_code))
        for words in (a[:4] + b[4:], b[:4] + a[4:], b[:2] + a[2:4] + b[4:]):
            with self.subTest(words=words):
                bad = patched(self.i.leaf_code, pc - 4, words)
                self.reject_structure(self.leaf_code(bad), "leaf w17_first: target")

    def test_wrong_register_or_funct3(self):
        pc = 0x84055622
        off = pc - 4 - BASE
        u, j = unpack('<II', self.i.leaf_code[off:off + 8])
        cases = [(u ^ (1 << 7), j), (u, j ^ (1 << 15)), (u, j ^ (1 << 7)),
                 (u ^ (4 << 7), j ^ (4 << 15)), (u, j ^ (1 << 12))]
        for uw, jw in cases:
            with self.subTest(uw=uw, jw=jw):
                b = patched(self.i.leaf_code, pc - 4, pack('<II', uw, jw))
                self.reject_structure(self.leaf_code(b), "expected AUIPC ra")

    def test_odd_alias_not_accepted_just_because_jalr_masks_bit_zero(self):
        pc = 0x84055622
        off = pc - 4 - BASE
        u, j = unpack('<II', self.i.leaf_code[off:off + 8])
        b = patched(self.i.leaf_code, pc - 4, pack('<II', u, j ^ (1 << 20)))
        self.reject_structure(self.leaf_code(b), "odd pre-mask JALR target")

    def test_retained_rx_call_target(self):
        pc = 2214942386
        b = patched(self.i.leaf_code, pc - 4, call(pc, v.PRIMARY_ENTRY))
        self.reject_structure(self.leaf_code(b), "w17_rx_init: retained target")

    def test_original_bodies_and_both_rx_fences(self):
        cases = [(v.OLD_FIRST + 6, 'original first'), (v.OLD_SECOND + 6, 'original second'),
                 (v.OLD_AUX + 6, 'original aux')]
        cases += [(pc + 2, 'original RX envelope') for pc in FENCES]
        for pc, label in cases:
            with self.subTest(pc=pc):
                self.reject_structure(self.leaf_code(flip(self.i.leaf_code, pc - BASE)), label)

    def test_gate_entry_tail_and_route(self):
        for pc in (v.GATE_ENTRY, GATE_TAIL + 8):
            with self.subTest(pc=pc):
                b = flip(self.i.leaf_code, pc - BASE)
                self.reject_structure(self.leaf_code(b), 'retained gate envelope')
        b = patched(self.i.leaf_code, v.GATE_JAL_PC, jal(v.GATE_JAL_PC, v.GATE_ENTRY + 2))
        self.reject_structure(self.leaf_code(b), 'leaf gate call: target mismatch')

    def test_extra_prefix_store_gap_or_trailing_write(self):
        store = patched(self.i.leaf_code, v.ENTRY + 0x28, pack('<I', 0x00a2a023))
        for b in (store, flip(self.i.leaf_code, v.PREFIX_END - BASE),
                  flip(self.i.leaf_code, v.LEAF_END - BASE), flip(self.i.leaf_code, v.CODE_BYTES - 1)):
            self.reject_structure(self.leaf_code(b), 'CODE outside relocation and leaf spans')

    def test_leaf_payload_edit_despite_matching_outer_hashes(self):
        i = self.leaf_code(flip(self.i.leaf_code, v.LEAF + 0x1ff - BASE))
        pins = replace(fixture_pins(i), leaf_section=self.pins.leaf_section)
        with self.assertRaisesRegex(v.VerificationError, 'leaf section: SHA-256'):
            v._verify(i, pins)

    def test_nonzero_parent_leaf_reservation(self):
        b = flip(self.i.prefix_code, v.LEAF - BASE)
        i = replace(self.i, prefix_code=b, prefix_raw_data=bind_data(self.i.prefix_raw_data, b))
        self.reject_structure(i, 'reservation is not zero-filled')

    def test_stale_code_digest_in_either_raw_data_view(self):
        for role, other in [('prefix', self.i.leaf_raw_data), ('leaf', self.i.prefix_raw_data)]:
            with self.subTest(role=role):
                i = replace(self.i, **{role + '_raw_data': other})
                self.reject_structure(i, role + ' raw DATA: stale/wrong embedded CODE digest')

    def test_extra_raw_data_write_in_either_view(self):
        for field in ('prefix_raw_data', 'leaf_raw_data'):
            for off in (0, D0 - 1, D1, v.DATA_BYTES - 1):
                with self.subTest(field=field, offset=off):
                    i = replace(self.i, **{field: flip(getattr(self.i, field), off)})
                    self.reject_structure(i, 'raw DATA outside CODE digest field')

    def test_manifest_pin_and_leaf_overlap(self):
        m = json.loads(self.i.selected_manifest)
        m['memory_layout']['occupied'].append({'start': v.LEAF_END - 1, 'end': v.LEAF_END + 1})
        i = replace(self.i, selected_manifest=json.dumps(m).encode())
        with self.assertRaisesRegex(v.VerificationError, 'selected manifest: SHA-256'):
            v._verify(i, self.pins)
        self.reject_structure(i, 'leaf overlaps manifest reservation')

    def test_raw_and_published_data_are_not_interchangeable(self):
        i = replace(self.i, leaf_published_data=self.i.leaf_raw_data)
        with self.assertRaisesRegex(v.VerificationError, 'leaf published DATA: SHA-256'):
            v._verify(i, self.pins)
        i = replace(self.i, leaf_published_data=None)
        with self.assertRaisesRegex(v.VerificationError, 'supply both published DATA'):
            v._verify(i, self.pins)
        i = replace(i, prefix_published_data=None)
        self.assertEqual(v._verify(i, self.pins)['published_data_identity'], 'not supplied')


if __name__ == '__main__':
    unittest.main()

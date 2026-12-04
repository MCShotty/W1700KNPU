"""Focused offline tests. Synthetic instruction streams are not selected-image evidence."""
from importlib.util import find_spec
import json
import os
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
import unittest

import selected_caller_audit as a


def h(x):
    return x.to_bytes(2, 'little')


def w(x):
    return x.to_bytes(4, 'little')


# Synthetic expectations encoded from the reviewed mnemonics, not caches of
# an alleged capture. Used to exercise byte equality as well as link decoding.
def demo_native(ret_width=2):
    first = (h(0x1141) + h(0x4505) + h(0xc606) + w(0x8d3f90ef) +
             h(0x87aa) + h(0x40b2) + w(0xba8f7717) + w(0x7cf72323) +
             h(0x85aa) + w(0x00011517) + w(0xd4850513) + h(0x0141) + w(0xfabf806f))
    second = (h(0x1141) + h(0x4565) + h(0xc606) + w(0xf4cf90ef) +
              w(0xba8f6797) + w(0x48a7a223) + h(0x67a1) + h(0x97aa) +
              w(0x0fe00713) + h(0xc118) + h(0x0541) + w(0xfea79ee3) + h(0x40b2) + h(0x0141) +
              (h(0x8082) if ret_width == 2 else w(0x00008067)))
    return {'b928': a.BytesAt(0x8400b928, first), 'baae': a.BytesAt(0x8400baae, second)}


def demo_moved(anchor):
    # lui/addi prove an absolute indirect target; the call itself is C.JALR.
    ops = (h(0x1141) + h(0xc606) + w(0x840052b7) + w(0x20028293) +
           h(0x4501 | anchor.kind << 2) + h(0x9282))
    return a.BytesAt(anchor.draft, ops + h(1) * ((anchor.size - len(ops)) // 2))


def pair(pc, dest, upper=1, base=1, link=1):
    d = (dest - pc) & a.MASK
    return (w(((d + 0x800) & 0xfffff000) | upper << 7 | 0x17) +
            w((d & 0xfff) << 20 | base << 15 | link << 7 | 0x67))


def j(pc, dest):
    i = (dest - pc) & 0x1fffff
    return w(((i & 0x100000) << 11) | ((i & 0x7fe) << 20) |
             ((i & 0x800) << 9) | (i & 0xff000) | 0x6f)


def beq_ra_a4(pc, dest):
    i = (dest - pc) & 0x1fff
    return w(((i & 0x1000) << 19) | ((i & 0x7e0) << 20) | 14 << 20 | 1 << 15 |
             ((i & 30) << 7) | ((i & 0x800) >> 4) | 0x63)


def demo_dispatch():
    # Only the reviewed comparisons. Terminal NOPs mark synthetic boundaries
    # and must not execute. No inputs preload RA, A0 or A1.
    start, done, cb_done = 0x84008000, 0x84008100, 0x84008120
    entries = a.CALLBACK_RAS + a.CHECKED_RAS
    fallback = start + 12 * len(entries)
    checked, callback = fallback + 8, fallback + 16
    data = bytearray(cb_done + 4 - a.GETTER)

    def put(pc, insns):
        data[pc - a.GETTER:pc - a.GETTER + len(insns)] = insns

    put(a.GETTER, j(a.GETTER, start))
    for k, value in enumerate(entries):
        p = start + 12 * k
        put(p, w(((value + 0x800) & 0xfffff000) | 0x737) +
            w((value & 0xfff) << 20 | 0x70713) +
            beq_ra_a4(p + 8, callback if k < len(a.CALLBACK_RAS) else checked))
    put(fallback, w(0x08000713) + j(fallback + 4, a.FALLBACK))
    put(checked, w(0x00008593) + j(checked + 4, done))
    put(callback, w(0x00008593) + j(callback + 4, cb_done))
    for end in (a.FALLBACK, done, cb_done):
        put(end, w(0x13))
    return a.BytesAt(a.GETTER, bytes(data))


class DecodeTests(unittest.TestCase):
    def test_original_links_and_types(self):
        for anchor, pc, ra in zip(a.ANCHORS, (0x8400b92e, 0x8400bab4), (0x8400b932, 0x8400bab8)):
            with self.subTest(anchor=anchor.name):
                p = a.registered_prefix(anchor, 'original', demo_native()[anchor.name])
                self.assertEqual((p.call.pc, p.call.after, p.call.relative, p.call.rd, p.kind),
                                 (pc, ra, a.GETTER, 1, anchor.kind))

    def test_compressed_and_pair_link_widths(self):
        c = a.allocator_prefix(a.BytesAt(a.GETTER - 6, h(0x4505) + h(0x2011) + h(1)))
        self.assertEqual((c.call.relative, c.call.after), (a.GETTER, a.GETTER - 2))
        pc = 0x84055d52
        p = a.allocator_prefix(a.BytesAt(pc, h(0x4505) + pair(pc + 2, a.GETTER) + h(1)))
        self.assertEqual((p.call.pc, p.call.after), (pc + 6, pc + 10))
        moved = demo_moved(a.ANCHORS[0])
        p = a.registered_prefix(a.ANCHORS[0], 'relocated', moved)
        self.assertEqual((p.call.op, len(p.call.raw), p.call.after), ('jalr', 2, moved.base + 16))

    def test_spoofed_link_and_type_refused(self):
        anchor = a.ANCHORS[0]
        native = demo_native()[anchor.name]
        for rd in (0, 5):  # same J immediate, wrong architectural link register
            d = native.data[:6] + w((0x8d3f90ef & ~(31 << 7)) | rd << 7) + native.data[10:]
            with self.assertRaisesRegex(a.Refusal, 'must link to x1'):
                a.registered_prefix(anchor, 'original', a.BytesAt(native.base, d))
        d = native.data[:2] + h(0x4509) + native.data[4:]
        with self.assertRaisesRegex(a.Refusal, 'wrong allocator ID'):
            a.registered_prefix(anchor, 'original', a.BytesAt(native.base, d))

    def test_spoofed_relocation_and_boundary_refused(self):
        anchor = a.ANCHORS[0]
        for body, error in ((pair(anchor.outer, anchor.draft + 2), 'does not reach'),
                            (pair(anchor.outer, anchor.draft, base=5), 'spoofed outer'),
                            (pair(anchor.outer, anchor.draft, link=5), 'spoofed outer'),
                            (pair(anchor.outer, anchor.draft | 1), 'noncanonical')):
            with self.subTest(error=error), self.assertRaisesRegex(a.Refusal, error):
                a.outer_link(a.BytesAt(anchor.outer, body), anchor.outer, anchor.draft)
        section = a.BytesAt(anchor.outer, pair(anchor.outer, anchor.draft) + h(1))
        self.assertEqual(a.outer_link(section, anchor.outer, anchor.draft)['natural_return'], anchor.outer + 8)
        with self.assertRaisesRegex(a.Refusal, 'inside an instruction'):
            a.outer_link(section, anchor.outer + 2, anchor.draft)
        bad_inner = a.BytesAt(anchor.draft, h(0x4505) + pair(anchor.draft + 2, a.GETTER, base=5) + h(1))
        with self.assertRaisesRegex(a.Refusal, 'unresolved|consumed'):
            a.allocator_prefix(bad_inner)

    def test_unregistered_call_and_rebuild_body_change_refused(self):
        anchor = a.ANCHORS[0]
        moved = demo_moved(anchor)
        with self.assertRaisesRegex(a.Refusal, 'unregistered draft extent'):
            a.registered_prefix(anchor, 'relocated', a.BytesAt(moved.base + 2, moved.data))
        native = demo_native()[anchor.name]
        changed = native.data[:10] + h(1) + native.data[12:]  # not a change to the link
        with self.assertRaisesRegex(a.Refusal, 'every native byte'):
            a.require_identical_body(a.BytesAt(native.base, changed), native)

    def test_guard_match_is_exact_and_byte_bound(self):
        image = demo_dispatch()
        d = a.Dispatch(image)
        for ra in (0x8400b932, 0x8400bab8):
            self.assertEqual(d.path(ra)[0], 'checked')
            for near in (ra - 2, ra + 1, ra + 2):
                self.assertEqual(d.path(near)[0], 'fallback')
        self.assertEqual(d.path(0x8400a39a)[0], 'callback')
        changed = bytearray(image.data)
        changed[d.body.base - image.base] ^= 4
        with self.assertRaises(a.Refusal):
            a.Dispatch(a.BytesAt(image.base, bytes(changed)))
        changed = bytearray(image.data)
        changed[a.FALLBACK - image.base] ^= 4
        with self.assertRaisesRegex(a.Refusal, 'does not preserve'):
            d.check_preserved_in(a.BytesAt(image.base, bytes(changed)))

    def test_rehashed_or_substituted_input_cannot_choose_the_pins(self):
        with TemporaryDirectory() as temp:
            bad = Path(temp) / 'counterfeit.elf'
            bad.write_bytes(b'not the reviewed artifact')
            with self.assertRaisesRegex(a.Refusal, 'review pin'):
                a.pinned(bad, a.DRAFT_ELF_SHA, 'draft ELF')
            with self.assertRaisesRegex(a.Refusal, 'selected raw CODE.*review pin'):
                a.audit(bad, bad, bad)


@unittest.skipUnless(find_spec('unicorn'), 'Unicorn with RV32 is required for the replay tests')
class ReplayTests(unittest.TestCase):
    def test_original_valid_and_relocated_fallback_real_cpu_steps(self):
        guard = a.Dispatch(demo_dispatch())
        for anchor in a.ANCHORS:
            for mode, body, route in (('original', demo_native()[anchor.name], 'checked'),
                                      ('relocated', demo_moved(anchor), 'fallback')):
                with self.subTest(anchor=anchor.name, mode=mode):
                    p = a.registered_prefix(anchor, mode, body)
                    result = a.replay(body, p, guard, route)
                    entry = next(row for row in result['trace'] if row['pc'] == a.GETTER)
                    self.assertEqual((entry['ra'], entry['a0']), (p.call.after, anchor.kind))
                    last = result['trace'][-1]
                    self.assertEqual(last['pc'], guard.targets[route])
                    if route == 'checked':
                        self.assertEqual(last['a1'], p.call.after)
                    else:
                        self.assertEqual((last['pc'], last['a4']), (a.FALLBACK, 0x80))

    def test_fabricated_evidence_rejected_against_fresh_replay(self):
        anchor = a.ANCHORS[0]
        body = demo_native()[anchor.name]
        prefix = a.registered_prefix(anchor, 'original', body)
        fresh = a.encode(a.replay(body, prefix, a.Dispatch(demo_dispatch()), 'checked'))
        a.check_evidence(fresh, fresh)
        forged = json.loads(fresh)
        forged['trace'][-1]['ra'] += 2
        with self.assertRaisesRegex(a.Refusal, 'differs from fresh'):
            a.check_evidence(a.encode(forged), fresh)
        with self.assertRaisesRegex(a.Refusal, 'differs from fresh'):
            a.check_evidence(b'{"loader_accepted":true,"guard_execution":"checked"}\n', fresh)


@unittest.skipUnless(shutil.which('clang') and shutil.which('ld.lld') and find_spec('elftools') and
                     find_spec('unicorn'), 'same-address test needs clang, ld.lld, pyelftools and Unicorn')
class SourceRebuildTests(unittest.TestCase):
    def test_complete_rebuild_and_matching_guard_trace(self):
        guard = a.Dispatch(demo_dispatch())
        for width in (2, 4):
            originals = demo_native(width)
            rebuilt, info = a.rebuild(originals, 'clang', None)
            self.assertEqual(info['baae_terminal_width'], width)
            self.assertEqual(rebuilt, originals)
            for anchor in a.ANCHORS:
                old, new = originals[anchor.name], rebuilt[anchor.name]
                p, q = a.registered_prefix(anchor, 'original', old), a.registered_prefix(anchor, 'same-address', new)
                self.assertEqual(a.replay(old, p, guard, 'checked'), a.replay(new, q, guard, 'checked'))


class PinnedArtifactsTests(unittest.TestCase):
    def test_exact_selected_artifact_audit(self):
        names = ('AUDIT_SELECTED_CODE', 'AUDIT_DRAFT_CODE', 'AUDIT_DRAFT_ELF')
        paths = [os.environ.get(name) for name in names]
        if not any(paths):
            self.skipTest('pinned local inputs not configured; no selected artifact proof performed')
        self.assertTrue(all(paths), 'configure all three pinned local paths')
        result = a.audit(*(Path(p) for p in paths), clang=os.getenv('AUDIT_CLANG', 'clang'),
                         ld_path=os.getenv('AUDIT_LD_PATH'))
        self.assertEqual([r['anchor'] for r in result['anchors']], ['b928', 'baae'])
        for anchor, row in zip(a.ANCHORS, result['anchors']):
            old, new, rebuilt = row['cases']
            self.assertEqual([c['route'] for c in row['cases']], ['checked', 'fallback', 'checked'])
            self.assertEqual([c['allocator_id'] for c in row['cases']], [anchor.kind] * 3)
            self.assertEqual(old['natural_return'], anchor.native + 10)
            self.assertNotEqual(new['natural_return'], old['natural_return'])
            self.assertNotEqual(new['natural_return'], row['draft_outer_call']['natural_return'])
            self.assertEqual(new['stop_before'], a.FALLBACK)
            self.assertEqual(old['body_sha256'], rebuilt['body_sha256'])
            self.assertEqual(old['trace'], rebuilt['trace'])


if __name__ == '__main__':
    unittest.main()

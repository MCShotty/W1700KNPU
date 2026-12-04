"""Synthetic unit tests, plus opt-in tests of identified loader windows.

python -m unittest -v test_primary_order
RXP_ORDER_REPO=/checkout [RXP_ORDER_CACHE=/cache] python -m unittest -v test_primary_order
"""
import os
import unittest

from audit_primary_order import (
    AuditError, HOOK, Image, POLL, PUBLISH, RESUME, STUB, STUB_END, WORKER,
    _bind, _first_effect, audit, decode_order, instruction, load_views,
    native_abi, preserve, producer, sha,
)
from primary_order_rv import CODE_BASE


def enc_jal(pc, target, rd=0):
    # Synthetic fixture/mutation encoder. The decoder is also tested against
    # literal encodings from s3, s5, and s6, not merely against this encoder.
    d = target - pc
    if d & 1 or not -(1 << 20) <= d < (1 << 20):
        raise ValueError("not a JAL displacement")
    u = d & 0x1fffff
    return ((u & 0x100000) << 11 | (u & 0x7fe) << 20 |
            (u & 0x800) << 9 | (u & 0xff000) | rd << 7 | 0x6f)


def patched(code, *edits):
    new = bytearray(code)
    for pc, word, size in edits:
        off = pc - CODE_BASE
        if not 0 <= off <= len(new) - size:
            raise ValueError("fixture edit outside code")
        new[off:off + size] = word.to_bytes(size, "little")
    return bytes(new)


# Deliberately synthetic words. These are NOT assertions about the actual
# selected masks, replay register choices, or producer PC.
F1, F2, SW = 0x0110000F, 0x0150000F, 0x00D4A423


def fixture():
    return patched(bytes(STUB_END + 32 - CODE_BASE),
                   (HOOK, enc_jal(HOOK, STUB), 4),
                   (STUB, 0x4792, 2),       # c.lwsp a5, 4(sp)
                   (STUB + 2, F1, 4),
                   (STUB + 6, 0xC01C, 2),   # c.sw a5, 0(s0)
                   (STUB + 8, F2, 4),
                   (STUB + 12, enc_jal(STUB + 12, RESUME), 4),
                   (RESUME, SW, 4),        # sw a3, 8(s1)
                   (RESUME + 4, 0x8082, 2))


class DecoderTests(unittest.TestCase):
    def test_literal_jal_fields_and_signed_displacement(self):
        for pc, raw, rd, target in (
            (0x8400E51E, "6f60245e", 0, 0x84054B00),  # s3
            (0x8400C284, "6f80c417", 0, 0x84054400),  # s5
            (0x8400F8BE, "6f40e477", 0, 0x8405403C),  # s6
            (0x8400E500, "efb07fef", 1, 0x8400A3F6),  # independently encoded from s8
            (0x84000004, "eff0dfff", 1, 0x84000000),
        ):
            with self.subTest(pc=hex(pc)):
                decoded = Image(bytes.fromhex(raw), pc).at(pc)
                self.assertEqual((decoded.size, decoded.op, decoded.args), (4, "jal", (rd, target)))
                self.assertEqual(instruction(decoded)["link"], f"0x{pc + 4:08x}" if rd else None)

    def test_fence_fields_and_rvc_boundaries(self):
        # Start with a 16-bit insn, then FENCE, then a word whose *upper*
        # halfword looks like a MISC-MEM opcode if decoded at the wrong PC.
        buf = bytes.fromhex("0100 0f005001 13000f00 8290")
        seq = tuple(Image(buf).walk(CODE_BASE, CODE_BASE + len(buf)))
        self.assertEqual([i.size for i in seq], [2, 4, 4, 2])
        self.assertEqual([i.barrier for i in seq], [False, True, False, False])
        self.assertEqual(seq[1].args, (0, 1, 5, 0, 0))
        self.assertEqual(instruction(seq[1])["predecessor"], "w")
        self.assertEqual(instruction(seq[1])["successor"], "ow")
        self.assertEqual(Image(bytes.fromhex("0f003083")).at(CODE_BASE).args, (8, 3, 3, 0, 0))
        with self.assertRaisesRegex(AuditError, "crosses span"):
            tuple(Image(buf).walk(CODE_BASE, CODE_BASE + 4))
        with self.assertRaisesRegex(AuditError, "outside CODE"):
            Image(bytes.fromhex("6f00")).at(CODE_BASE)


class OrderTests(unittest.TestCase):
    def setUp(self):
        self.code = fixture()

    def test_owner_word_and_producer_are_decoded(self):
        img = Image(self.code)
        _, _, fences, load, owner, _ = decode_order(img)
        self.assertEqual(tuple(i.pc for i in fences), (STUB + 2, STUB + 8))
        self.assertEqual(load.args, (15, 2, 4))
        self.assertEqual(owner.args, (15, 8, 0))
        _, routes = producer(img, (PUBLISH, PUBLISH + 500))
        self.assertEqual(len(routes), 1)
        self.assertIsNone(routes[0][0])
        i = routes[0][1].store
        self.assertEqual((i.pc, i.op, i.args), (RESUME, "sw", (13, 9, 8)))

    def test_removed_fence_rejected_despite_decoy_elsewhere(self):
        for pc, word in ((STUB + 2, F1), (STUB + 8, F2)):
            with self.subTest(pc=hex(pc)), self.assertRaisesRegex(AuditError, "exactly two FENCEs"):
                decode_order(Image(patched(self.code, (pc, 0x13, 4), (STUB_END + 8, word, 4))))

    def test_two_fences_wrong_position_rejected(self):
        img = Image(patched(self.code, (STUB + 2, 0xC01C, 2), (STUB + 4, F1, 4)))
        with self.assertRaisesRegex(AuditError, "between the fences"):
            decode_order(img)

    def test_changed_fence_mask_is_not_preservation(self):
        original = decode_order(Image(self.code))[1]
        changed = Image(patched(self.code, (STUB + 2, 0x0FF0000F, 4)))
        decode_order(changed)  # Same shape, different claimed ordering operands.
        with self.assertRaisesRegex(AuditError, "selected instruction changed.*0x8405402e"):
            preserve(changed, original, "selected instruction changed")

    def test_changed_fence_mode_rejected(self):
        with self.assertRaisesRegex(AuditError, "ordinary FENCE"):
            decode_order(Image(patched(self.code, (STUB + 8, 0x8330000F, 4))))

    def test_retarget_and_unexpected_link(self):
        for pc, target, rd in ((HOOK, STUB + 2, 0), (STUB + 12, RESUME + 2, 0),
                               (STUB + 12, RESUME, 1)):
            with self.subTest(pc=hex(pc), rd=rd), self.assertRaisesRegex(AuditError, "expected jal"):
                decode_order(Image(patched(self.code, (pc, enc_jal(pc, target, rd), 4))))

    def test_owner_store_dependency_rejected(self):
        with self.assertRaisesRegex(AuditError, "reloaded word"):
            decode_order(Image(patched(self.code, (STUB + 6, 0xC018, 2))))

    def test_producer_store_width_and_no_misplaced_barrier(self):
        for word, msg in ((0x00D49423, "word store"), (0x0000100F, "misplaced MISC-MEM")):
            with self.subTest(word=hex(word)), self.assertRaisesRegex(AuditError, msg):
                _first_effect(Image(patched(self.code, (RESUME, word, 4))), RESUME, (RESUME, POLL))

    def test_producer_in_actual_link_continuation(self):
        writer = HOOK - 4
        code = patched(self.code, (writer, enc_jal(writer, HOOK), 4),
                       (RESUME, 0x8082, 2), (POLL, enc_jal(POLL, writer, 1), 4),
                       (POLL + 4, SW, 4), (POLL + 8, 0x8082, 2), (PUBLISH, 0x8082, 2))
        after, routes = producer(Image(code), (PUBLISH, PUBLISH + 500))
        self.assertTrue(after.returns)
        self.assertEqual([(call.pc, tail.store.pc) for call, tail in routes], [(POLL, POLL + 4)])
        # Keep the word store and all fence bytes, but remove the call into
        # the writer on this path. An unrelated call cannot link that store.
        wrong = patched(code, (POLL, enc_jal(POLL, writer - 2, 1), 4), (writer - 2, 0x8082, 2))
        with self.assertRaisesRegex(AuditError, "no unambiguous word store"):
            producer(Image(wrong), (PUBLISH, PUBLISH + 500))


class IdentityTests(unittest.TestCase):
    def test_mixed_published_data(self):
        views = tuple((f"code{i}".encode(), f"published{i}".encode()) for i in range(3))
        pins = tuple((n, sha(c), sha(d)) for n, (c, d) in zip(("selected", "reader", "consumer"), views))
        self.assertEqual(len(_bind(views, pins)), 3)
        mixed = (views[0], (views[1][0], views[2][1]), views[2])
        with self.assertRaisesRegex(AuditError, "reader: unrecognized published DATA"):
            _bind(mixed, pins)


class CheckedLoaderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        repo = os.environ.get("RXP_ORDER_REPO")
        cache = os.environ.get("RXP_ORDER_CACHE")
        if not repo:
            if cache:
                raise ValueError("RXP_ORDER_CACHE requires RXP_ORDER_REPO")
            raise unittest.SkipTest("set RXP_ORDER_REPO to exercise all three genuine loader windows")
        cls.views = load_views(repo, cache)

    def test_all_three_qualified(self):
        report = audit(self.views)
        rows = report["views"]
        self.assertEqual([r["name"] for r in rows], ["selected", "reader", "consumer"])
        for row in rows:
            self.assertEqual(row["fences"], rows[0]["fences"])
            self.assertEqual(row["owner"], rows[0]["owner"])
            self.assertTrue(row["producer_routes"])
            self.assertEqual([(j["lane"], j["target"], j["link"]) for j in row["public_lane_calls"]],
                             [(0, "0x8400a3f6", "0x8400e504"), (1, "0x8400a3f6", "0x8400e514")])

    def test_real_view_mutations_hit_instruction_checks_and_pair_check(self):
        selected, reader, consumer = self.views
        mixed = (selected, (reader[0], consumer[1]), consumer)
        with self.assertRaisesRegex(AuditError, "reader: unrecognized published DATA"):
            audit(mixed)
        for name, (code, _) in zip(("selected", "reader", "consumer"), self.views):
            with self.subTest(view=name):
                for fence in decode_order(Image(code))[2]:
                    with self.assertRaisesRegex(AuditError, "exactly two FENCEs"):
                        decode_order(Image(patched(code, (fence.pc, 0x13, 4))))
                with self.assertRaisesRegex(AuditError, "0x8400f5fe: expected jal"):
                    decode_order(Image(patched(code, (HOOK, enc_jal(HOOK, STUB + 2), 4))))
                pc = 0x8400E500
                with self.assertRaisesRegex(AuditError, "0x8400e500: expected jal"):
                    native_abi(Image(patched(code, (pc, enc_jal(pc, WORKER[0] + 2, 1), 4))))


if __name__ == "__main__":
    unittest.main()

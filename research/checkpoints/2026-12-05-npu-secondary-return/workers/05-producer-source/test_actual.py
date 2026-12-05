import json
import os
import unittest
from unittest.mock import patch

import actual


class SourceModelTest(unittest.TestCase):
    def test_stats_option_and_prewrap_result_in_model(self):
        ram = bytearray(0x4020)

        def put(at, n, value):
            off = at - actual.RAM
            ram[off:off + n] = value.to_bytes(n, "little")

        put(actual.PROD, 2, 0x3FFF)
        put(actual.TAB, 4, 0x40000100)
        put(actual.TOTAL, 4, 0xFFFFFFFF)
        put(actual.STATS + 0x18, 4, 0xFFFFFFFF)
        absent, prewrap = actual._source_ops({actual.RAM: bytes(ram)}, 7)
        self.assertEqual(prewrap, 0x4000)  # C does not publish the masked cursor.
        self.assertEqual([op for _, op in absent][-2:], [
            ["w", 0x400080FE, 2, 7], ["w", actual.TOTAL, 4, 0],
        ])
        put(actual.STATS_PTR, 4, actual.STATS)
        present, next_slot = actual._source_ops({actual.RAM: bytes(ram)}, 7)
        self.assertEqual(next_slot, prewrap)
        self.assertEqual([op for _, op in present[-2:]], [
            ["r", actual.STATS + 0x18, 4, 0xFFFFFFFF], ["w", actual.STATS + 0x18, 4, 0],
        ])


@unittest.skipUnless(os.environ.get("W27_REPLAY"), "hosted read-only W27 evidence is not configured")
class HostedReviewTest(unittest.TestCase):
    def test_check(self):
        report = actual.check()
        self.assertEqual(report["counts"], {
            "single_histories": 24, "stats_null": 12, "stats_present": 12,
            "wrap": 6, "wrap_with_stats": 3,
        })
        c = report["child_c"]
        self.assertEqual(c["entry"], "0x8405981c")
        core = [("r", 4), ("r", 2), ("r", 4), ("r", 4), ("w", 2), ("w", 4)]
        for branch, shape in (("null_stats", core), ("present_stats", core + [("r", 4), ("w", 4)])):
            self.assertEqual([(op["mode"], op["width"]) for op in c[branch]], shape)
            self.assertTrue(all(0x8405981C <= int(op["pc"], 16) < 0x84059854 for op in c[branch]))
        self.assertEqual([op["operation"] for op in c["present_stats"][-2:]],
                         ["old-secondary-stat", "new-secondary-stat"])
        self.assertEqual(report["native"]["mask_join_static"], "0x84004d5a")
        self.assertEqual(report["native"]["cursor_sh_observed"], "0x84004d6e")
        self.assertEqual(report["native"]["cursor_width"], 2)
        self.assertIs(report["physical"], False)
        self.assertLess(len(json.dumps(report).encode("utf-8")), 12 * 1024)

    def test_pc_only_faults_are_rejected(self):
        # Fault injection *after* the pinned read, to test the joins rather than
        # sit behind the index checksum. No file or normalized event is changed.
        read_index = actual._read_index
        for fault, message in (("c-order", "child C access PC order"), ("cursor", "native cursor SH PC")):
            with self.subTest(fault=fault):
                def faulty_read(*args):
                    index = read_index(*args)
                    detail = index["return"]["h0:empty"]["raw"]["child"]["detail"]
                    if fault == "c-order":
                        # Exchange two different valid C read PCs with the same width.
                        self.assertNotEqual(detail[3][0], detail[5][0])
                        detail[3][0], detail[5][0] = detail[5][0], detail[3][0]
                    else:
                        # Misattribute the cursor write to a different valid SH.
                        detail[-3][0] = detail[7][0]
                    return index

                with patch.object(actual, "_read_index", side_effect=faulty_read):
                    with self.assertRaisesRegex(actual.ReviewError, message):
                        actual.check()


if __name__ == "__main__":
    unittest.main()

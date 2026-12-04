import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import return_reset_diff as d


def ram_value(state, addr, size):
    off = addr - d.RAM
    return int.from_bytes(state.memory[d.RAM][off:off + size], "little")


class ContractChecks:
    def assert_effects_equal(self, want, got):
        self.assertEqual(len(want.trace), len(got.trace), "trace length")
        for i, (expected, actual) in enumerate(zip(want.trace, got.trace)):
            if expected != actual:
                self.fail(f"event {i}: expected {expected}, observed {actual}")
        self.assertEqual(want.memory.keys(), got.memory.keys())
        for base, expected in want.memory.items():
            actual = got.memory[base]
            self.assertEqual(len(expected), len(actual))
            if expected != actual:
                off = next(i for i, (a, b) in enumerate(zip(expected, actual)) if a != b)
                self.fail(f"byte {base + off:#x}: expected {expected[off]:#04x}, "
                          f"observed {actual[off]:#04x}")

    def test_return_half_width_stats_and_wrap(self):
        for wrap in (False, True):
            for stats in (False, True):
                with self.subTest(wrap=wrap, stats=stats):
                    scene = d.return_scene(wrap=wrap, stats=stats)
                    decorated = d.return_scene(wrap=wrap, stats=stats, decorated=True)
                    self.assertEqual(scene.memory, decorated.memory)
                    self.assertNotEqual(scene.a0 >> 16, decorated.a0 >> 16)
                    result = self.measure(scene)
                    self.assert_effects_equal(result, self.measure(decorated))
                    old, next_cursor = (127, 0) if wrap else (37, 38)
                    count = ram_value(scene, d.COUNT, 4)
                    slot = d.RING + 2 * old
                    want = [
                        ("call", d.ACQUIRE, d.RETURN_LOCK, 0x84004BAA),
                        ("r", d.PRODUCER, 2, old),
                        ("r", d.LIMIT, 4, 128),
                        ("r", d.RING_PTR, 4, d.RING),
                        ("r", d.COUNT, 4, count),
                        ("r", d.STATS_PTR, 4, d.STATS if stats else 0),
                        ("w", slot, 2, d.TICKET),
                        ("w", d.COUNT, 4, count + 1),
                        ("w", d.PRODUCER, 2, next_cursor),
                    ]
                    if stats:
                        want += [("r", d.STATS_WORD, 4, 0xFFFF),
                                 ("w", d.STATS_WORD, 4, 0x10000)]
                    want.append(("call", d.RELEASE, d.RETURN_LOCK, d.STOP))
                    self.assertEqual(result.trace, tuple(want))
                    # Compare the entire ring mapping (including both guards)
                    # and RAM, not just the updated counters/cursor.
                    before = scene.memory[d.RING_REGION]
                    off = slot - d.RING_REGION
                    ring = before[:off] + d.TICKET.to_bytes(2, "little") + before[off + 2:]
                    self.assertTrue(result.memory[d.RING_REGION] == ring, "wrong ring footprint")
                    ram = bytearray(scene.memory[d.RAM])
                    for op, addr, size, value in want:
                        if op == "w" and addr != slot:
                            at = addr - d.RAM
                            ram[at:at + size] = value.to_bytes(size, "little")
                    self.assertTrue(result.memory[d.RAM] == ram, "wrong RAM footprint")

    def test_reinit_full_interval_and_same_order_releases(self):
        scene = d.reinit_scene()  # not a continuation of any return case
        result = self.measure(scene)
        self.assertEqual(len(result.trace), 0x4000 + 7)
        self.assertEqual(result.trace[:3], (
            ("call", d.ACQUIRE, d.REINIT_A, 0x84004E2C),
            ("call", d.ACQUIRE, d.REINIT_B, 0x84004E38),
            ("r", d.TABLE_PTR, 4, d.TABLE),
        ))
        for i, actual in enumerate(result.trace[3:-4]):
            if actual != ("w", d.TABLE + 2 * i, 2, i):
                self.fail(f"table store {i:#x}: {actual}")
        self.assertEqual(result.trace[-4:], (
            ("w", d.CLEAR_GLOBAL, 2, 0), ("w", d.CLEAR_GP, 2, 0),
            ("call", d.RELEASE, d.REINIT_A, 0x84004E66),
            ("call", d.RELEASE, d.REINIT_B, d.STOP),
        ))
        before = scene.memory[d.TABLE_REGION]
        identity = b"".join(i.to_bytes(2, "little") for i in range(0x4000))
        expected = before[:d.PAGE] + identity + before[d.PAGE + 0x8000:]
        self.assertTrue(result.memory[d.TABLE_REGION] == expected, "wrong table/guard bytes")
        ram = bytearray(scene.memory[d.RAM])
        for addr in (d.CLEAR_GLOBAL, d.CLEAR_GP):
            at = addr - d.RAM
            ram[at:at + 2] = b"\0\0"
        self.assertTrue(result.memory[d.RAM] == ram, "clear touched other bytes")


class OracleTests(ContractChecks, unittest.TestCase):
    def measure(self, scene):
        return d.oracle(scene)

    def test_unpinned_file_rejected(self):
        with TemporaryDirectory() as tmp:
            bogus = Path(tmp) / "not-code"
            bogus.write_bytes(b"not a TX7 image")
            with self.assertRaisesRegex(ValueError, "SHA-256-pinned"):
                d.NativeTX7(bogus)


class PinnedRawTests(ContractChecks, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = os.environ.get("W22_TX7")
        if not path:
            why = "W22_TX7 not set: original TX7 bytes were not tested"
            if os.environ.get("W22_REQUIRE_RAW") == "1":
                raise RuntimeError(why)
            raise unittest.SkipTest(why)
        cls.native = d.NativeTX7(path)  # wrong hash is an error, not a skip

    def measure(self, scene):
        observed = self.native.run(scene)
        self.assert_effects_equal(d.oracle(scene), observed)
        return observed


if __name__ == "__main__":
    unittest.main()

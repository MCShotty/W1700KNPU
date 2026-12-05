import os
import unittest
from types import SimpleNamespace

from actual_table_lifetime import _capture, _owned_fixture, actual_inputs
from w25_state import StateError


_CODE, _WRITE = 1, 2  # Synthetic callback kinds; not emulator or device constants.


class _Probe:
    def __init__(self):
        self.hooks = {}
        self.memory = {}

    def hook_add(self, kind, hook):
        self.hooks[kind] = hook

    def mem_read(self, addr, width):
        return self.memory[addr][:width]

    def enter(self, pc):
        self.hooks[_CODE](self, pc, 4, None)

    def write_event(self, addr, width, value):
        self.hooks[_WRITE](self, _WRITE, addr, width, value, None)


class AdapterTests(unittest.TestCase):
    def test_capture_uses_boundary_reads_and_all_in_window_store_events(self):
        runner = SimpleNamespace(Uc=_Probe, UC_HOOK_CODE=_CODE, UC_HOOK_MEM_WRITE=_WRITE,
                                 RAM=0x1000, TABLE=0x2000)
        pair = SimpleNamespace(SITE=0x40, EPILOGUE=0x60)
        seed = {runner.RAM: b"seed", runner.TABLE: b"\x5a\x5a\x7e"}

        def execute(_code, initial, _scene, op, _raw, child, _size):
            self.assertEqual(op, "put")
            self.assertFalse(child)
            with self.assertRaises(TypeError):
                initial[runner.RAM] = b"bad!"
            vm = runner.Uc()
            vm.memory = {a: bytearray(b) for a, b in initial.items()}
            vm.write_event(0x3000, 4, 1)  # outside the interval
            vm.enter(pair.SITE)
            vm.write_event(runner.TABLE, 2, 0xA5C3005A)
            vm.write_event(runner.RAM, 1, ord("s"))  # same-value store
            vm.write_event(0x3000, 1, 7)  # outside the watches, but inside the interval
            # Independently supplied end data, including an unexplained canary change.
            vm.memory[runner.TABLE][:] = b"\x5a\x00\x11"
            vm.enter(pair.EPILOGUE)
            vm.memory[runner.TABLE][-1] = 0xFF  # outside the interval
            vm.write_event(runner.TABLE + 2, 1, 0xFF)
            return dict(halt=None, ret=0)

        runner.execute = execute
        capture = _capture(runner, pair, b"", seed, None, 0xA5C3005A, child=False, size=1)
        self.assertIs(runner.Uc, _Probe)
        self.assertEqual(capture.before, seed)
        self.assertEqual(capture.after, {runner.RAM: b"seed", runner.TABLE: b"\x5a\x00\x11"})
        self.assertEqual(capture.writes, (("w", runner.TABLE, 2, 0x5A),
                                          ("w", runner.RAM, 1, ord("s")), ("w", 0x3000, 1, 7)))

    def test_ownership_comes_from_held_ledger_and_slot_reservation(self):
        runner = SimpleNamespace(LIMIT=0, TAB=4, PROD=8, CONS=12, COUNT=16, PTR=20)
        scene = SimpleNamespace(tokens=lambda: ([0, 1], [2, 3]), limit=4,
                                consumer=3, producer=1, decorated=True)
        fixture = _owned_fixture(runner, scene, 3)
        self.assertEqual(fixture.raw_id, 0xA5C30003)
        self.assertEqual((fixture.ownership.ticket, fixture.ownership.reserved_slot), (3, 1))
        for not_held in (0, 4):
            with self.subTest(ticket=not_held), self.assertRaisesRegex(StateError, "ownership"):
                _owned_fixture(runner, scene, not_held)
        scene.producer = 0  # a resident slot even though the ticket is held
        with self.assertRaisesRegex(StateError, "reserve the producer slot"):
            _owned_fixture(runner, scene, 3)


@unittest.skipUnless(os.environ.get("W25_ACTUAL") == "1", "requires the verified local W25 sandbox")
class ActualInputsTests(unittest.TestCase):
    def test_checked_pair_has_width_bearing_stores_and_intact_canaries(self):
        report = actual_inputs()
        self.assertRegex(report["pair"], r"^[0-9a-f]{64}$")
        self.assertTrue(report["inputs_unchanged"])
        self.assertEqual(report["runs"], 8)
        expected = {
            # old producer, new producer, consumer, optional stat, stores, changed ID bytes
            "h0:empty": (3, 4, 2, None, 3, 2),
            "h0:middle": (9, 10, 3, 0, 4, 2),
            "h0:wrap": (63, 0, 55, 0, 4, 2),
            "h0:one-byte": (3, 4, 2, None, 3, 1),
        }
        self.assertEqual(set(report["cases"]), set(expected))
        for name, (old, new, consumer, stat, stores, delta) in expected.items():
            with self.subTest(case=name):
                row = report["cases"][name]
                self.assertTrue(row["canaries_retained"])
                self.assertEqual((row["old_slot"], row["next_producer"], row["consumer"], row["stats_after"]),
                                 (old, new, consumer, stat))
                for role in ("parent", "child"):
                    self.assertEqual(row[role], dict(stores=stores, id_store_bytes=2, id_changed_bytes=delta))


if __name__ == "__main__":
    unittest.main()

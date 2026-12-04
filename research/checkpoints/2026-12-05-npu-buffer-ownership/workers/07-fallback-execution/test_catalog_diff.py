"""No optional raw cases: supported paths run; unreachable paths get proofs."""
from collections import Counter
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest

import catalog_diff as cd


class SyntheticCTests(unittest.TestCase):
    """These fixture rows and states are never installed in a native emulator."""

    @classmethod
    def setUpClass(cls):
        tmp = TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.fixture = cd.build_c(Path(tmp.name), shared=False)

    def run_fixture(self, case):
        subprocess.run([str(self.fixture), case], check=True, timeout=10)

    def test_defined_zero_size_in_synthetic_c(self):
        self.run_fixture("zero")

    def test_missing_definition_in_synthetic_c(self):
        self.run_fixture("missing")

    def test_start_limit_and_modular_attempt_width_in_synthetic_c(self):
        self.run_fixture("start-width")

    def test_joint_quota_and_order_in_synthetic_c(self):
        self.run_fixture("quota")


class RawTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inventories = cd.load_inventories()  # both full pins; fail on a missing input
        tmp = TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.ref = cd.load_reference(Path(tmp.name))

    def test_rom_classifies_both_selector_bands(self):
        for inv in self.inventories:
            with self.subTest(image=inv.rom.pin.name):
                audit = cd.inventory_report(inv)
                self.assertEqual((audit['defined'], audit['absent_count']), (24, 232))
                self.assertEqual(audit['zero_size_defined'], [])
                self.assertEqual(audit['tags'], {0: 24})
                self.assertEqual((audit['min_size'], audit['max_size'], audit['total_size']),
                                 (4, 303168, 753176))
                slots = cd.pinned_pointer_slots(inv.rom)
                for listing, band, count in zip(inv.lists, (range(0x81, 0x100), range(0x81)), (6, 18)):
                    # Verify absences against the actual key lanes, up to the
                    # first sentinel, rather than executing absent IDs.
                    self.assertEqual(inv.rom.uint(slots + 8 * listing.selector, 4), listing.root)
                    lane_addresses = range(listing.root, listing.sentinel, 8)
                    keys = tuple(inv.rom.uint(a, 2) for a in lane_addresses)
                    self.assertEqual(inv.rom.uint(listing.sentinel, 2), 0xffff)
                    self.assertEqual(keys, tuple(d.kind for d in listing.definitions))
                    self.assertEqual(len(keys), count)
                    self.assertTrue(set(keys) <= set(band))
                    self.assertEqual(tuple(k for k in band if k not in keys), listing.absent)
                    self.assertTrue(all(inv.rom.uint(a + 4, 4) > 0 for a in lane_addresses))
                    self.assertTrue(all(inv.rom.uint(a + 2, 1) == 0 for a in lane_addresses))

    def test_all_positive_kinds_alignment_and_hits(self):
        for inv in self.inventories:
            with self.subTest(image=inv.rom.pin.name):
                trials = cd.positive_trials(inv, self.ref)
                kinds = {d.kind for d in inv.definitions}
                allocated, cached, groups = set(), set(), set()
                paths = Counter()
                self.assertEqual(len(trials), 25)
                for trial in trials:
                    before = cd.State()
                    for s in trial:
                        paths[s.path] += 1
                        d = inv.definition(s.request)
                        if s.path == 'hit':
                            cached.add(s.request.kind)
                            self.assertEqual(s.returned, dict(before.ordered)[s.request.kind])
                            self.assertEqual(s.state, before)
                            self.assertIn(cd.HIT_PC, s.marks)
                        else:
                            allocated.add(s.request.kind)
                            groups.add(s.request.selector)
                            self.assertIn(s.path, ('first', 'round-up', 'aligned'))
                            self.assertEqual(s.returned % 32, 0)
                            self.assertEqual(s.returned, cd.BASE + cd.align(before.used))
                            self.assertEqual(s.state.used, s.returned - cd.BASE + d.size)
                            self.assertLessEqual(s.state.used, cd.POOL)
                            self.assertEqual(s.state.ordered, before.ordered + ((s.request.kind, s.returned),))
                            self.assertEqual(s.state.attempts, before.attempts + 1)
                            self.assertIn(cd.COMMIT_PC, s.marks)
                            self.assertEqual(cd.ROUND_PC in s.marks, s.path == 'round-up')
                            self.assertEqual(cd.FIRST_PC in s.marks, s.path == 'first')
                            pointer = cd.POINTERS + s.request.selector * cd.STRIDE
                            self.assertIn(cd.Mem('r', pointer, 4, inv.lists[s.request.selector].root), s.trace)
                        before = s.state
                self.assertEqual(allocated, kinds)
                self.assertEqual(cached, kinds)
                self.assertEqual(groups, set(cd.Selector))
                self.assertEqual(paths['first'], 25)
                self.assertEqual(paths['hit'], 51)
                self.assertGreaterEqual(paths['round-up'], 24)
                self.assertGreaterEqual(paths['aligned'], 1)
                self.assertEqual(sum(paths.values()), 102)

    def test_bounded_refusal_routes_have_exact_rom_certificates(self):
        for inv in self.inventories:
            with self.subTest(image=inv.rom.pin.name):
                proof = cd.exhaustion(inv)  # DP and independent subset enumeration must agree
                self.assertLess(proof.max_entries, cd.CAP)
                self.assertGreater(proof.total_rounded_bytes, cd.POOL)
                steps = cd.boundary_trial(inv, self.ref, proof)
                n = len(proof.best_prefix)
                end = steps[n - 1].state
                self.assertEqual(tuple(k for k, _ in end.ordered), proof.best_prefix)
                self.assertEqual(end.count, n)
                self.assertEqual(end.attempts, n)
                self.assertEqual(cd.align(end.used), proof.max_rounded_bytes)
                self.assertEqual(proof.max_rounded_bytes + proof.gap_to_pool, cd.POOL)
                self.assertTrue(all(cd.QUOTA_PC not in s.marks for s in steps))
                if proof.exact_full_subsets:
                    self.assertEqual(proof.gap_to_pool, 0)
                    refuse, hit, repeat = steps[n:]
                    self.assertEqual(hit.path, 'hit')
                    self.assertEqual(hit.state, refuse.state)
                    for i, s in enumerate((refuse, repeat), 1):
                        self.assertEqual(s.path, 'start-bound')
                        self.assertEqual(s.returned, cd.REFUSAL)
                        self.assertIn(cd.START_REFUSE_PC, s.marks)
                        self.assertEqual((s.state.ordered, s.state.used), (end.ordered, end.used))
                        self.assertEqual(s.state.attempts, n + i)
                        self.assertNotIn(s.request.kind, proof.best_prefix)
                else:
                    # A complete negative reachability check, not a skipped native refusal.
                    self.assertGreaterEqual(proof.gap_to_pool, cd.ALIGN)
                    self.assertEqual(len(steps), n + 1)
                    self.assertEqual((steps[-1].path, steps[-1].state), ('hit', end))
                    self.assertTrue(all(cd.START_REFUSE_PC not in s.marks for s in steps))
                executed = sum(cd.START_REFUSE_PC in s.marks for s in steps)
                self.assertEqual(executed, 2 if proof.exact_full_subsets else 0)
                print(f"{inv.rom.pin.name}: exact full subsets={proof.exact_full_subsets}, "
                      f"max rounded prefix={proof.max_rounded_bytes}, gap={proof.gap_to_pool}, "
                      f"max entries={proof.max_entries}; native start refusals={executed}, quota=0")


if __name__ == '__main__':
    unittest.main()

"""An upstream clock implementation may replace our copy only with the same selector."""
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'research/checkpoints/2026-12-02-upstream-refresh'))
import verify_refresh as refresh


class CarrierClockTests(unittest.TestCase):
    def test_accept_only_the_line_join(self):
        old = b'before\n' + refresh.WRAPPED + b'\nafter\n'
        refresh.clock_lines(old, old.replace(refresh.WRAPPED, refresh.INLINE))

    def test_reject_selector_or_surrounding_code_changes(self):
        old = refresh.WRAPPED + b'\nwritel(val, base + REG_NP_SCU_SSTR);'
        new = old.replace(refresh.WRAPPED, refresh.INLINE)
        for change in (new.replace(b' | REG_USB_PCIE_SEL_MASK', b''),
                       new.replace(b'writel(val', b'writel(0'), new + b'\n'):
            with self.subTest(change=change), self.assertRaises(ValueError):
                refresh.clock_lines(old, change)

    def test_refuse_missing_or_ambiguous_source(self):
        for old in (b'', refresh.WRAPPED * 2):
            with self.subTest(old=old), self.assertRaises(ValueError):
                refresh.clock_lines(old, old.replace(refresh.WRAPPED, refresh.INLINE))

    def test_label_is_the_exact_package_and_revision(self):
        with TemporaryDirectory() as td:
            tree = Path(td)
            p = tree / 'compat_version'
            rev = b'r1-example\n'
            p.write_bytes(b'compat-wireless-7.2-20-' + rev)
            self.assertEqual(refresh.backport_label(tree, rev), refresh.before.digest(p))
            for bad in (b'compat-wireless-7.2-21-' + rev, b'compat-wireless-7.2-20-r2-example\n'):
                p.write_bytes(bad)
                with self.assertRaises(ValueError):
                    refresh.backport_label(tree, rev)

    def test_normalized_entry_preserves_mode_and_rejects_drift(self):
        row = ('compat_version', dict(kind='file', sha256='b', mode=0o644))
        normalize = lambda rows: list(refresh.checked_entry(rows, row[0], 'a', 'b'))
        self.assertEqual(normalize([row]), [(row[0], dict(kind='file', sha256='a', mode=0o644))])
        for bad in ([], [row, row], [(row[0], dict(kind='file', sha256='x'))],
                    [(row[0], dict(kind='link', sha256='b'))]):
            with self.assertRaises(ValueError):
                normalize(bad)

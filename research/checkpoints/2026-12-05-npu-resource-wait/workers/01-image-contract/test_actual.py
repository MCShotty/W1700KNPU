"""Unit missing-evidence controls and the real local W31 check when configured."""
import json
import os
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import actual
import image_contract as c


class ActualTests(unittest.TestCase):
    def test_missing_environment(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(actual.MissingEvidence, 'W31_PARENT_CODE'):
                actual.check()

    def test_missing_local_pair(self):
        with TemporaryDirectory() as empty:
            with patch.dict(os.environ, dict.fromkeys(actual.ENV, empty), clear=True):
                with self.assertRaisesRegex(actual.MissingEvidence, 'W31_HERE/PAIR.json'):
                    actual.check()

    def test_measured_w31(self):
        if not any(os.environ.get(name) for name in actual.ENV):
            self.skipTest('W31 local evidence environment is not configured')
        report = actual.check()  # no fixture, mock, fallback or guest execution
        self.assertEqual(report['scope'], 'offline-static')
        self.assertEqual(report['different_code_bytes'], 54)
        for name, fingerprint in actual.PINS.items():
            self.assertEqual(report['hashes'][name], fingerprint)
        self.assertTrue(report['shipping_distinct'])
        self.assertEqual(set(report['sections']), set(c.SPECS))
        self.assertEqual(set(report['symbols']), {sym for _, _, sym in c.SPECS.values()})
        self.assertEqual(set(report['w30_sections']), set(c.W30))
        for key in ('first', 'retry'):
            self.assertEqual(report['original']['truth_tables'][key], dict(zero=c.WAIT, nonzero=c.SPAN))
            for asset in ('stock', 'reference'):
                self.assertIn(report['original'][asset][key], ('native-address', 'aligned-fragment'))
        self.assertEqual(report['route']['call']['target'], c.LEAF)
        self.assertEqual(report['route']['joins']['zero']['target'], c.WAIT)
        self.assertEqual(report['route']['joins']['nonzero']['target'], c.SPAN)
        self.assertEqual(report['native_delay']['link'], c.RETRY)
        self.assertEqual(report['native_delay']['argument'], 100)
        owner = report['superseded']
        self.assertEqual(owner['before'], '5bb6c2b8af01dfcde80c8a78defdd7257f36e84035da6b9bd90512f84ff11ff2')
        self.assertEqual(owner['after'], '3e77b1b20c9a933d9fe3ea51c9d29d804bfba559b14227309b977540dafac469')
        self.assertEqual(owner['allowed_spans'], [dict(pc=c.FIRST, bytes=4), dict(pc=c.RETRY, bytes=4)])
        self.assertEqual((owner['changed'], owner['unchanged_outside']), (8, 204))
        self.assertEqual(json.loads(json.dumps(report)), report)


if __name__ == '__main__':
    unittest.main()

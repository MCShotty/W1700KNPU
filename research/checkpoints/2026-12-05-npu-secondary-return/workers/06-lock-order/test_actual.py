import json
import os
import unittest
from unittest.mock import patch

import actual


class EncodingTests(unittest.TestCase):
    def test_do_not_conflate_link_and_tail_or_sh_and_sw(self):
        self.assertEqual(actual._jal((4, 0x000000EF), 0x100), (1, 0x100))
        self.assertEqual(actual._jal((4, 0x0000006F), 0x100), (0, 0x100))
        self.assertEqual(actual._memop((4, 0x00001023)), ('w', 2))
        self.assertEqual(actual._memop((4, 0x00002023)), ('w', 4))
        self.assertEqual(actual._memop((2, 0xC000)), ('w', 4))


@unittest.skipUnless(os.environ.get('W27_REPLAY'), 'hosted W27_REPLAY is not configured')
class HostedActualTests(unittest.TestCase):
    def test_hosted_check(self):
        result = actual.check()
        self.assertLess(len(json.dumps(result).encode()), 12 * 1024)
        self.assertEqual(result['index_inventory'], {'return': 24, 'prefix': 12, 'dual': 12})
        self.assertEqual(result['normal']['cases'], 24)
        self.assertEqual(result['normal']['caller_returns'], 48)
        self.assertEqual(result['normal']['wrapped_cases'], 6)
        self.assertEqual(result['links']['acquire_jal']['link'], '0x84004d22')
        self.assertEqual(result['links']['release_jal'], {
            'pc': '0x84004d7c', 'rd': 0, 'target': '0x8400651c', 'preserves_caller_link': True,
        })
        passive = result['passive']
        self.assertEqual((passive['cases'], passive['image_captures'], passive['control_scenes']), (12, 24, 2))
        self.assertEqual(passive['caller_returns'], 0)
        self.assertIs(passive['resumed'], False)
        for hart in (0, 7):
            for stop, n, access, width in (
                ('status', 2, 'r', 4), ('table', 7, 'w', 2), ('total', 8, 'w', 4),
                ('stat', 10, 'w', 4), ('cursor', 11, 'w', 2), ('release', 13, 'w', 4),
            ):
                with self.subTest(hart=hart, stop=stop):
                    cut = passive['cuts'][f'h{hart}:{stop}']
                    self.assertEqual((cut['events_before'], cut['access'], cut['width']), (n, access, width))
            cursor = passive['cuts'][f'h{hart}:cursor']
            self.assertEqual((cursor['parent_pc'], cursor['child_pc']), ('0x84004d6e', '0x84004d6e'))

    def test_same_non_pc_projection_with_wrong_control_pc_is_rejected(self):
        read_json = actual._read_json

        def changed_control(path, expected=None):
            data, pin = read_json(path, expected)
            if path.name == 'PREFIX_FULL.json':
                # Keep the same before map, order, addresses, widths and values.
                # Change only a completed event's PC, in memory, not on disk.
                data['controls']['h0']['parent'][0][0] += 2
            return data, pin

        with patch.object(actual, '_read_json', changed_control):
            with self.assertRaisesRegex(actual.AuditError, 'not the exact PC-bearing control prefix'):
                actual.check()


if __name__ == '__main__':
    unittest.main()

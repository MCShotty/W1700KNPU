import sys
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'docs/maintenance/rea-20261203'))
from check_transcript import check, correlated
from smoke import SAMPLE


def row(direction, **fields):
    return dict(direction=direction, message=dict(jsonrpc='2.0', **fields))


def trace():
    recv = lambda n, data: row('receive', id=n, result=data)
    def pair(i, tool, args, payload):
        return [row('send', id=i, method='tools/call', params=dict(name=tool, arguments=args)),
                recv(i, dict(structuredContent=payload))]
    return [row('send', id=1, method='initialize'), recv(1, dict(serverInfo=dict(name='rea', version='7.0.0'))),
            row('send', method='notifications/initialized'),
            *pair(2, 'open_binary', dict(provider_id='ghidra'), dict(result=dict(sha256=SAMPLE, format='elf'))),
            *pair(3, 'procedure_pseudo_code', dict(procedure='sum_of_inputs'),
                  dict(evidence_id='proof', provider=dict(id='ghidra', version='12.2'),
                       subject=dict(identity=dict(sha256=SAMPLE)), normalized_result='int sum_of_inputs(){return b + a;}')),
            *pair(4, 'close_binary', {}, dict(result=None))]


class TestReaLauncherProof(unittest.TestCase):
    def test_positive_correlated_calls(self):
        self.assertEqual(check(trace()), 'proof')

    def test_substituted_provider_or_sample(self):
        for field in ('provider', 'sample', 'decompiled text'):
            records = trace()
            ev = records[6]['message']['result']['structuredContent']
            if field == 'provider':
                ev['provider']['version'] = '12.1.2'
            elif field == 'sample':
                ev['subject']['identity']['sha256'] = '0' * 64
            else:
                ev['normalized_result'] = 'sum_of_inputs'
            with self.subTest(field=field), self.assertRaises(ValueError):
                check(records)

    def test_reused_id_and_unanswered_requests(self):
        records = trace()
        for bad in (records[:-1], records + records[:2], records[:1] + records[3:]):
            with self.assertRaises(ValueError):
                correlated(bad)

    def test_reply_cannot_masquerade_as_notification(self):
        with self.assertRaisesRegex(ValueError, 'Malformed notification'):
            correlated(trace() + [row('receive', result={})])

    def test_no_missing_or_erroneous_close(self):
        records = trace()
        with self.assertRaises(ValueError):
            check(records[:-2])
        records[-1]['message']['result']['isError'] = True
        with self.assertRaises(ValueError):
            check(records)

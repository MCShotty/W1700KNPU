"""Standard-library replay/refusal fixtures only. Run: python3 -B test_owner_artifacts.py."""
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import owner_artifacts as o


RETRY = """Native hardware reply 337 [31, 0, 0] 0
Cold scoped stop (18, 24, 0) PC 0x840d4d74 fault []
ValueError: Cold callback did not return: ((18, 24, 0), '0x840d4d74', '0x84200000', '0x0', [])
           Finished with result: exit-code
"""


def write(path, obj):
    path.write_bytes(o.dump(obj) + b'\n')


def cells(n):
    return dict.fromkeys(o.CELLS, 0) | {'primary0': n}


def sample(ms, effect, reads, pc=0x840d4d74, pending=0):
    return dict(pc=pc, ms=ms, at_irq_return=pc == o.RV_END,
                hits=dict.fromkeys(o.COUNTERS, reads), owners={
                    o.INODE: [0] * 7 + [effect, effect, 0], o.TAIL: [0] * 10},
                pci_reads=reads, stores=[], callback=[0x8400fc2c],
                gate=[0x84100004], receiver=[0x84044800],
                scan=dict(native=1, bad=0, fallback=0, pending=pending, translated=reads,
                          words=20998 * reads, geometry=dict(native=1, translated=0, refused=0, pending=0)))


def before(i):
    return cells(2 if i == 339 else int(i >= 312))


def after(i):
    return cells(2) if i == 338 else before(i)


class OwnerTest(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        d = Path(tmp.name)
        self.run = d / 'run'
        self.run.mkdir()
        self.dest = d / 'scratch'
        self.dest.mkdir()
        base = d / 'joint7-b'
        proof = base / 'proof'
        trial = proof / 'trial-01'
        trial.mkdir(parents=True)
        rows = []
        for i in range(1, 340):
            request = [0, 1, i] + [0] * 17
            request[11:14] = {337: (31, 0, 0), 338: o.CMD}.get(i, (0, 0, 0))
            rows.append([i, pack('<20I', *request).hex(), 1, bytes(80).hex()])
        write(trial / 'wire.json', rows)
        write(proof / 'wire.json', rows[:301])
        write(proof / 'result.json', {'fixture': 'constructor'})
        write(trial / 'hardware.json', {'rc': 0, 'wire': 339})
        write(trial / 'handoff.json', {'bases': {'fixture': {'registers': [1, 2, 3, 4]}}})
        write(base / 'budget.json', dict(profile='packet-scan', seconds=3600, cpu_percent=100, swap=0, trials=1))
        (d / 'hold-a').mkdir()
        for p in (d / 'hold-a', base):
            (p / 'publication.so').write_bytes(b'NOT an executable: replay fixture')
        joint = d / 'JOINT.json'
        write(joint, {'fixture': True})
        self.ref = o.Reference.read(base, joint, {'lock': 'fixture'})
        self.changes = [dict(where='between', before_serial=312, changed={'primary0': [0, 1]}),
                        dict(where='wire', serial=338, request=rows[337][1], flags=1,
                             changed={'primary0': [1, 2]})]

    def journal(self, through):
        j = o.Journal(self.run, self.ref)
        for i, r in enumerate(self.ref.wire[:through], 1):
            j.before(i, bytes.fromhex(r[1]), before(i))
            j.reply(i, r, after(i))
            if i == 301:
                j.constructor(j.rows, self.ref.constructor, cells(9), extended=True, math=True)
                j.link_tail(self.dest)
        return j

    def owner(self):
        return dict(**self.ref.pins, pin=self.ref.pin, changes=self.changes, hardware=False,
                    matched_replies=339, wire_table_offsets=o.CELLS, after_reset=cells(0),
                    after_301=cells(9), after_339=cells(4), handoff=self.ref.handoff['bases'],
                    parked=[1] * 8, drain=[0] * 13, admission=0)

    def tail(self, *rows, partial=b''):
        # The s2 journal opens the scratch symlink; writer/validator use the host file.
        (self.dest / 'tail-338.jsonl').write_bytes(b''.join(o.dump(r) + b'\n' for r in rows) + partial)

    def test_atomic_no_clobber(self):
        path = self.run / 'sample.json'
        o.put(path, cells(1))
        with self.assertRaises(FileExistsError):
            o.put(path, cells(2))
        with patch.object(o.os, 'link', side_effect=OSError('interrupted before publication')):
            with self.assertRaises(OSError):
                o.put(self.run / 'next.json', cells(3))
        self.assertEqual(list(self.run.iterdir()), [path])
        self.assertEqual(o.load(path), cells(1))

    def test_pre338_survives_no_return_prefix_is_independent(self):
        j = self.journal(337)
        path = self.run / 'reply-337.json'
        saved = path.read_bytes()
        self.assertEqual(o.progress(self.run, self.ref)['status'], 'NO_338_CALL_EVIDENCE')
        with self.assertRaisesRegex(o.Refusal, 'Unexpected request'):
            j.before(338, bytes(80), before(338))
        j.before(338, bytes.fromhex(self.ref.wire[337][1]), before(338))
        # At native-call entry, both the pre-call sample and prior match are readable.
        self.assertEqual(o.load(self.run / 'before-338.json')['observed'], cells(1))
        self.assertEqual(path.read_bytes(), saved)
        bad = self.ref.wire[337][:]
        bad[2] = 2
        with self.assertRaisesRegex(o.Refusal, 'Unexpected actual reply'):
            j.reply(338, bad, after(338))
        self.assertFalse((self.run / 'reply-338.json').exists())
        (self.run / 'run.log').write_text(RETRY)
        o.record_exit(self.run, 1)
        self.assertEqual(o.prefix(self.run, self.ref), dict(status='PREFIX', through=337,
            wire_prefix=o.wire_sha(self.ref.wire[:337]), observed=cells(1), after_reset=cells(0),
            changes=self.changes[:1]))
        self.assertEqual(o.progress(self.run, self.ref)['status'], 'SLICE_BUDGET_NONRETURN_338')
        with self.assertRaises(OSError):
            o.full(self.run, self.ref)

    def test_stop_discriminants_match_scoped_logging(self):
        r = o.diagnose(RETRY)
        self.assertEqual((r['pc'], r['txn_bad'], r['faults']), (0x840d4d74, 0, []))
        self.assertEqual(o.diagnose(RETRY.replace("'0x0'", "'0x1'"))['status'], 'DEVICE_MODEL_REFUSAL_338')
        bad = "Cold scoped stop (18, 24, 0) PC 0x840d4d74 fault [(19, '0x3e900000', 4, '0x840d4d74')]\n"
        self.assertEqual(o.diagnose(bad)['status'], 'GUEST_MEMORY_FAULT_338')
        stalled = RETRY.splitlines()[1] + '\nValueError: No INODE effect progress for three minutes\n'
        self.assertEqual(o.diagnose(stalled)['status'], 'PROGRESS_GUARD_REFUSAL_338')
        self.assertEqual(o.diagnose('Finished with result: timeout\n')['status'], 'NO_338_STOP_EVIDENCE')
        with self.assertRaises(o.Refusal):
            o.diagnose(RETRY.replace("'0x84200000'", "'0x84200004'"))

    def test_readback_is_not_effect_progress_and_irq_end_is_not_reply(self):
        j = self.journal(337)
        row = self.ref.wire[337]
        j.before(338, bytes.fromhex(row[1]), before(338))
        a, b, c = sample(10000, 0, 1), sample(20000, 0, 2), sample(30000, 1, 3)
        self.tail(a, b, partial=b'{')
        q = o.progress(self.run, self.ref)
        self.assertEqual(q['status'], 'IN_FLIGHT_OR_INTERRUPTED_338')
        self.assertTrue(q['tail']['trailing_partial'])
        self.tail(a, b, c)
        self.assertEqual(o.progress(self.run, self.ref)['status'], 'EFFECT_PROGRESS_338')
        end = sample(40000, 1, 4, o.RV_END)
        self.tail(a, b, c, end)
        self.assertEqual(o.progress(self.run, self.ref)['status'], 'IRQ_RETURN_SAMPLE_338')
        self.assertEqual(o.prefix(self.run, self.ref)['through'], 337)
        j.reply(338, row, after(338))
        self.assertEqual(o.progress(self.run, self.ref)['status'], 'RETURNED_338')
        for wrong in (sample(40000, 1, 4, o.RV_END, pending=1), sample(40000, 1, 4)):
            self.tail(a, b, c, wrong)
            with self.assertRaisesRegex(o.Refusal, 'contradicts present tail'):
                o.progress(self.run, self.ref)
        self.tail(a, b, c, dict(end, at_irq_return=False))
        with self.assertRaisesRegex(o.Refusal, 'PC/time/return flag'):
            o.progress(self.run, self.ref)

    def test_refuse_wrong_run_row_or_prefix_digest(self):
        self.journal(337)
        p = self.run / 'reply-337.json'
        original = o.load(p)
        wrong_row = original['row'][:]
        wrong_row[2] += 1
        for k, v in [('run_id', 'f' * 32), ('row', wrong_row), ('wire_prefix', o.wire_sha(self.ref.wire[:336]))]:
            with self.subTest(field=k):
                write(p, dict(original, **{k: v}))
                with self.assertRaises(o.Refusal):
                    o.prefix(self.run, self.ref)
        # A torn or invalid suffix cannot invalidate an earlier complete prefix.
        self.assertEqual(o.prefix(self.run, self.ref, 336)['status'], 'PREFIX')

    def test_full_needs_terminal_evidence_and_refuses_semantic_mismatch(self):
        j = self.journal(339)
        self.tail(sample(10000, 1, 1), sample(20000, 2, 2, o.RV_END))
        self.assertEqual(o.prefix(self.run, self.ref, 339)['status'], 'PREFIX')
        j.finish(self.owner(), self.ref.hardware, self.ref.handoff)
        with self.assertRaises(OSError):
            o.full(self.run, self.ref)
        ep, tp = self.run / 'process-exit.json', self.run / 'owner-terminal.json'
        o.record_exit(self.run, 1)
        with self.assertRaisesRegex(o.Refusal, 'wait seal'):
            o.full(self.run, self.ref)
        ep.unlink()
        o.record_exit(self.run, 0)
        self.assertEqual(o.full(self.run, self.ref)['status'], 'FULL')
        original = o.load(tp)
        mutations = [dict(original, hardware={'rc': -1}), dict(original, handoff={'bases': {}})]
        mutations += [dict(original, owner=dict(original['owner'], **{k: v})) for k, v in
                      [('admission', 1), ('wire339', o.wire_sha(self.ref.wire)), ('parked', [1] * 7 + [0]),
                       ('drain', [0] * 12 + [1]), ('matched_replies', 337)]]
        for i, changed in enumerate(mutations):
            with self.subTest(mutation=i):
                write(tp, changed)
                ep.unlink()
                o.record_exit(self.run, 0)  # independent semantic checks, not just the seal
                with self.assertRaises(o.Refusal):
                    o.full(self.run, self.ref)
        write(tp, original)
        ep.unlink()
        o.record_exit(self.run, 0)
        with (self.run / 'tail-338.jsonl').open('ab') as f:
            f.write(b'{')
        with self.assertRaisesRegex(o.Refusal, 'torn or unsealed'):
            o.full(self.run, self.ref)

    def test_legacy_actual_point_schema_never_upgrades_prefix_to_full(self):
        log = self.run / 'run.log'
        lines = []
        for i in o.POINTS:
            p = dict(serial=i, observed=after(i), wire_prefix=o.wire_sha(self.ref.wire[:i]),
                     callback_returned=True, physical=False,
                     changes=self.changes[:(0 if i < 312 else 1 if i < 338 else 2)])
            write(self.run / f'through-{i}.json', p)
            lines.append('POINT ' + o.dump(p).decode())
        log.write_text('\n'.join(lines) + '\n')
        self.assertEqual(o.prefix(self.run, self.ref, 337, points=True)['status'], 'POINT_RECEIPT')
        with self.assertRaises(o.Refusal):
            o.full(self.run, self.ref, points=True)
        lines.append('RESULT ' + o.dump(self.owner()).decode())
        log.write_text('\n'.join(lines) + '\n')
        self.assertEqual(o.full(self.run, self.ref, points=True)['status'], 'FULL_RECEIPT')
        log.write_text('\n'.join(lines + [lines[-1]]) + '\n')
        with self.assertRaises(o.Refusal):
            o.full(self.run, self.ref, points=True)
        p = self.run / 'through-312.json'
        write(p, dict(o.load(p), observed=cells(5)))
        with self.assertRaisesRegex(o.Refusal, 'history fork'):
            o.prefix(self.run, self.ref, points=True)


if __name__ == '__main__':
    unittest.main()

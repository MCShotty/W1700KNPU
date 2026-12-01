"""Exercise the successor replay's source selection and cross-stage bindings."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import npu_replay_proof as proof
import npu_successor_replay as replay


def put(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return proof.digest(path)


class SuccessorReplayTests(unittest.TestCase):
    def plan(self):
        runtime = {f'input-{i}': f'{i:064x}' for i in range(330)}
        name = '.local/npu-successor-modules/new/result.json'
        result = dict(format=proof.SUCCESSOR_PLAN, runtime_bindings=330, runtime_inputs=runtime,
                      capsule_sha256='c'*64, source_lock_sha256='d'*64, source_contract_sha256='e'*64,
                      producer=name, producer_sha256='f'*64, config_sha256='1'*64,
                      launcher_sha256='2'*64, checker_sha256='3'*64, bwrap_sha256='4'*64)
        result['inputs'] = runtime | {proof.SOURCE_LOCK: result['source_lock_sha256'],
                    proof.SUCCESSOR_CONTRACT: result['source_contract_sha256'],
                    name: result['producer_sha256'], 'firmware/build.config': result['config_sha256'],
                    proof.REPLAY_LAUNCHER: result['launcher_sha256'],
                    proof.REPLAY_CHECKER: result['checker_sha256'], proof.REPLAY_BWRAP: result['bwrap_sha256']}
        return result

    def test_successor_requires_exact_input_map(self):
        plan = self.plan()
        self.assertEqual(proof.plan_cohort(plan)['producer_sha256'], plan['producer_sha256'])
        for name in (proof.SUCCESSOR_CONTRACT, plan['producer'], 'input-2'):
            with self.subTest(name=name):
                changed = dict(plan, inputs=plan['inputs'] | {name: 'b'*64})
                with self.assertRaisesRegex(ValueError, 'membership or control'):
                    proof.plan_cohort(changed)
        with self.assertRaisesRegex(ValueError, 'membership or control'):
            proof.plan_cohort(dict(plan, inputs=plan['inputs'] | {'extra': 'a'*64}))

    def test_legacy_does_not_qualify_the_successor_world(self):
        plan = self.plan()
        cohort = proof.plan_cohort(plan) | {'source_lock_sha256': plan['source_lock_sha256']}
        proof.bind_world_replay(cohort, plan['source_lock_sha256'], plan['producer_sha256'], plan['source_contract_sha256'])
        with self.assertRaisesRegex(ValueError, 'producer differ'):
            proof.bind_world_replay({'source_lock_sha256': plan['source_lock_sha256']},
                plan['source_lock_sha256'], plan['producer_sha256'], plan['source_contract_sha256'])
        with self.assertRaisesRegex(ValueError, 'producer differ'):
            proof.bind_world_replay(cohort, plan['source_lock_sha256'], '1'*64, plan['source_contract_sha256'])

    def test_copy_picks_new_driver_and_keeps_legacy_profiles_out(self):
        with TemporaryDirectory(prefix='rv32-cohort-fixture-') as directory:
            root = Path(directory)
            reuse = dict(root=root / 'baseline', files={})
            required = ['tests/npu/raw.py', '.build/merged-openwrt/target/linux/generic/kernel-6.18',
                        proof.REPLAY_BWRAP, '.build/openwrt/dl/cache', '.local/old-output/profile-0/rpc.jsonl']
            for name in required:
                reuse['files'][name] = put(reuse['root'] / name, name.encode())
            authority = root / 'authority'
            key = '.local/merge-nonoc-20260923/mt76-merged/npu.c'
            producer = '.local/npu-successor-modules/a/result.json'
            checked = dict(inputs={key: put(authority / key, b'new driver')},
                           artifacts={}, receipt=producer, receipt_sha256=put(authority / producer, b'new producer'))
            tracked = {proof.SOURCE_LOCK: put(root / proof.SOURCE_LOCK, b'promoted')}
            files, chosen = replay.map_sources(tracked, {'tests/npu/raw.py': reuse['files']['tests/npu/raw.py']},
                reuse, authority, checked, {'files': tracked}, '6.18.52')
            self.assertEqual(chosen[key], authority / key)
            self.assertEqual(chosen[producer], authority / producer)
            self.assertNotIn(required[-1], files)
            with self.assertRaisesRegex(ValueError, 'tracked source'):
                replay.map_sources(tracked, {}, reuse, authority, checked,
                                   {'files': {'firmware/other': 'a'*64}}, '6.18.52')

    def test_selected_copy_can_preserve_old_same_named_file(self):
        with TemporaryDirectory(prefix='rv32-selected-fixture-') as directory:
            root = Path(directory)
            canonical = put(root / 'module', b'baseline')
            candidate = root / 'authority/module'
            expected = put(candidate, b'successor')
            with self.assertRaisesRegex(AssertionError, 'pre-copy-drift'):
                replay.capsule.copy_files(root, root / 'dest', {'module': expected})
            replay.capsule.copy_files(root, root / 'dest', {'module': expected}, selected_sources={'module': candidate})
            self.assertEqual(proof.digest(root / 'dest/module'), expected)
            self.assertEqual(proof.digest(root / 'module'), canonical)
            self.assertFalse((root / 'dest/module').stat().st_mode & 0o222)


class WaitClientTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory(prefix='successor-wait-test-')
        self.addCleanup(directory.cleanup)
        self.control = Path(directory.name) / 'control'
        self.control.mkdir()
        self.output = self.control.parent / 'output'
        self.name = 'wait-fixture'
        self.unit = replay.locations(self.name)[2]
        self.pin = 'a' * 64
        self.boot = 'test-boot'
        self.plan = {'boot': self.boot, 'launcher_sha256': proof.digest(replay.ROOT / proof.REPLAY_LAUNCHER)}

    def client_row(self):
        return dict(plan=self.pin, boot=self.boot, unit=self.unit, linux_client_pid=73, linux_client_start_ticks=456)

    def mock_dispatch(self, stack):
        stack.enter_context(patch.dict(os.environ, WSL_DISTRO_NAME='Ubuntu', WSL_INTEROP='/run/WSL/1_interop'))
        stack.enter_context(patch.object(replay, 'load_plan', return_value=(self.control, self.output, self.unit, self.plan)))
        stack.enter_context(patch.object(replay, 'unit_state', return_value={'ActiveState': 'inactive', 'MainPID': '0'}))
        stack.enter_context(patch.object(replay, 'scratch_mount'))
        return stack.enter_context(patch.object(replay.subprocess, 'run', return_value=SimpleNamespace(returncode=0)))

    def test_native_client_waits_with_original_limits_and_stop_hook(self):
        argv = replay.dispatch_command(self.name, self.pin, self.unit, '/run/WSL/1_interop')
        self.assertEqual(argv[:3], ['systemd-run', '--user', '--wait'])
        self.assertFalse({'--no-block', '--scope'} & set(argv))
        self.assertTrue({'MemorySwapMax=0', 'Restart=no', 'MemoryMax=419430400', 'Nice=19'} <= set(argv))
        self.assertIn('ExecStopPost=/usr/bin/python3 -u -B ' + str(replay.ROOT / proof.REPLAY_LAUNCHER) +
                      f' terminal --name {self.name} --plan-sha256 {self.pin}', argv)
        with self.assertRaisesRegex(ValueError, 'interop'):
            replay.dispatch_command(self.name, self.pin, self.unit, '')

    def test_exited_client_or_pid_reuse_never_counts_as_attached(self):
        proc = self.control.parent / 'proc/73'
        proc.mkdir(parents=True)
        (proc / 'exe').symlink_to('/usr/bin/python3')
        (proc / 'cwd').symlink_to(replay.ROOT)
        args = ['/usr/bin/python3', '-u', '-B', proof.REPLAY_LAUNCHER, 'dispatch', '--name', self.name,
                '--plan-sha256', self.pin]
        (proc / 'cmdline').write_bytes(b'\0'.join(map(os.fsencode, args)) + b'\0')
        (proc / 'stat').write_text('73 (python3) S ' + '0 ' * 18 + '456')
        replay.save(self.control / 'wait-client-start.json', self.client_row())
        check = lambda: replay.verify_wait_client(self.control, self.name, self.pin, self.unit, self.boot,
                                                  procfs=proc.parent)
        check()
        (proc / 'stat').write_text('73 (python3) S ' + '0 ' * 18 + '789')
        with self.assertRaisesRegex(ValueError, 'matching live'):
            check()
        (proc / 'stat').write_text('73 (python3) Z ' + '0 ' * 18 + '456')
        with self.assertRaisesRegex(ValueError, 'not live'):
            check()

    def test_duplicate_attempt_is_refused_before_spawning(self):
        with ExitStack() as stack:
            run = self.mock_dispatch(stack)
            self.output.mkdir()
            with self.assertRaisesRegex(ValueError, 'fresh, unused'):
                replay.dispatch(self.name, self.pin)
            self.assertFalse((self.control / 'wait-client-start.json').exists())
            run.assert_not_called()

    def test_waiter_exit_alone_is_not_replay_success(self):
        with ExitStack() as stack:
            self.mock_dispatch(stack)
            self.assertEqual(replay.dispatch(self.name, self.pin), 1)
        row = json.loads((self.control / 'wait-client-exit.json').read_bytes())
        self.assertEqual(row['wait_returncode'], 0)
        self.assertFalse(row['matching_terminal_success'])

    def test_matching_terminal_is_reported_without_rewriting_it(self):
        def finish(*args, **kwargs):
            replay.save(self.control / 'started.json', dict(observation={'invocation': 'f'*32},
                        private_receipts={'plan.json': self.pin}))
            replay.save(self.control / 'terminal.json', dict(passed=True, plan=self.pin, boot=self.boot,
                        invocation='f'*32, service_result='success', exit_code='exited', exit_status='0'))
            return SimpleNamespace(returncode=0)
        with ExitStack() as stack:
            run = self.mock_dispatch(stack)
            run.side_effect = finish
            self.assertEqual(replay.dispatch(self.name, self.pin), 0)
        row = json.loads((self.control / 'wait-client-exit.json').read_bytes())
        self.assertTrue(row['matching_terminal_success'])
        self.assertEqual(row['terminal_sha256'], proof.digest(self.control / 'terminal.json'))


if __name__ == '__main__':
    unittest.main()

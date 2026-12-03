"""Check API delivery provenance and reject one wrong implementation per module."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

from check_abi import check as check_abi
from rom_asset import need

HERE = Path(__file__).resolve().parent
PRIVATE = HERE.parents[2] / '.local/maintenance-disk-20261203'
CASES = {
    'rom-layout': ('rom_layout', '"patch_ver": patch_ver,', '"patch_ver": hw_sw_ver,',
                   'test_rom_layout.InspectPatchTests.test_big_endian_fields_and_consumed_bytes'),
    'response-witness': ('response_witness', "'physical_mcu_reply': False", "'physical_mcu_reply': True",
                         'test_response_witness.ResponseWitnessTests.test_summaries'),
    'skb-queue': ('skb_queue', 'return ptr\n', 'return successor\n',
                  'test_independent.IndependentContracts.test_fifo_against_deque'),
    'linear-tx': ('linear_skb', 'not (cpu | dma) % PAGE', 'True',
                  'test_independent.IndependentContracts.test_skb_refusals_precede_guest_writes'),
    'wm-rx-ring': ('wm_rx_ring', 'and head == (tail + queued) % n', 'and True',
                   'test_independent.IndependentContracts.test_rx_completion_requires_distinct_live_storage_and_a_posted_slot'),
    'scatter-skb': ('scatter_skb', 'slot.dma + _HEADROOM, slot.length', 'slot.dma, slot.length',
                    'test_scatter_skb.ScatterTests.test_replay'),
    'scatter-audit': ('scatter_audit', 'count >= ring_size', 'count > ring_size',
                      'test_independent.IndependentContracts.test_no_ring_reuse_without_consumption'),
    'replay-qualification': ('qual_radio', 'fwdl_consumer_idx=0', "fwdl_consumer_idx=transfer['fwdl_consumer_idx']",
                             'test_review_checks.ReviewControls.test_unobserved_consumer_cannot_move'),
}


def text_hash(text):
    return sha256((text.replace('\r\n', '\n').rstrip('\n') + '\n').encode()).hexdigest()


def exercise(work, module, before, after, test):
    path = work / (module + '.py')
    src = path.read_text()
    need(src.count(before) == 1, 'Control no longer matches ' + module)
    args = [sys.executable, '-E', '-B', '-m', 'unittest', '-q', test]
    clean = subprocess.run(args, cwd=work, capture_output=True, text=True, timeout=30)
    need(clean.returncode == 0 and 'Ran 1 test' in clean.stderr, 'Baseline failed: ' + clean.stderr)
    path.write_text(src.replace(before, after))
    try:
        changed = subprocess.run(args, cwd=work, capture_output=True, text=True, timeout=30)
        need(changed.returncode == 1 and ('FAIL: ' + test.split('.')[-1]) in changed.stderr
             and test in changed.stderr and 'ERROR:' not in changed.stderr,
             'Mutant survived or failed for the wrong reason: ' + module + '\n' + changed.stderr)
    finally:
        path.write_text(src)


def review():
    results = {}
    requests, responses = set(), set()
    with TemporaryDirectory() as tmp:
        work = Path(tmp) / 'research/checkpoints/radio'
        work.mkdir(parents=True)
        for f in HERE.glob('*.py'):
            shutil.copyfile(f, work / f.name)
        for task, (module, before, after, test) in CASES.items():
            receipt, = PRIVATE.glob('api-worker-' + task + '-*.json')
            r = json.loads(receipt.read_bytes())
            need(r['task'] == task and r['endpoint'] == 'https://api.openai.com/v1/responses'
                 and (r['http'], r['status'], r['model'], r['effort']) == (200, 'completed', 'gpt-6.2-sol', 'max'),
                 'Unqualified API delivery: ' + task)
            need(r['request_id'] not in requests and r['response_id'] not in responses, 'Duplicated delivery')
            requests.add(r['request_id']); responses.add(r['response_id'])
            delivered = json.loads(r['answer'])
            need(set(delivered) == {module + '.py', 'test_' + module + '.py'}, 'Unexpected worker files')
            files = {name: dict(delivered=text_hash(text), reviewed=text_hash((HERE / name).read_text()))
                     for name, text in delivered.items()}
            exercise(work, module, before, after, test)
            children = [name for name in r['agents'] if name.startswith('/root/')]
            need(children and len(children) == len(set(children)), 'Missing or repeated child worker')
            results[task] = dict(module=module, files=files, children=len(children),
                                 test=test, baseline='passed', altered_implementation='rejected')
    return dict(model='gpt-6.2-sol', reasoning='max', requests=len(requests),
                children=sum(v['children'] for v in results.values()), workers=results, abi=check_abi(),
                file_hash_format='UTF-8, LF, exactly one trailing newline', hardware_tested=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    result = review()
    with args.output.open('x') as out:
        json.dump(result, out, indent=2)
        out.write('\n')

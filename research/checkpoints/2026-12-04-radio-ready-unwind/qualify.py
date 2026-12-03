"""Recompute the historic image witness and audit both immutable fresh-reset receipts."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re

from historical import inspect, need
from launch import AREA, BASE, HERE, PRE, PRIOR, ROOT
from witness import verify_poll


def sha(path):
    return sha256(path.read_bytes()).hexdigest()


def qualify(chain, hold):
    need(sha(PRE/'EVIDENCE.json') == PRIOR, 'Predecessor changed')
    prev = json.loads((PRE/'EVIDENCE.json').read_bytes())
    lock = sha(ROOT/'firmware/source-lock.json')
    need(lock == prev['source_lock'], 'Selected lock changed')
    runs = {}
    frozen_hash = None
    modules = None
    for label, profile, rc, pending in ((chain, 'chain', -5, 0), (hold, 'hold', -12, 126)):
        need(re.fullmatch('[a-z][a-z0-9-]{0,24}', label), 'Invalid label')
        path = AREA/label
        raw, wire = path/'proof/result.json', path/'proof/wire.json'
        d = json.loads(raw.read_bytes())
        r = d['response']
        prior = prev['runs'][profile]
        pins = json.loads((path/'inputs.json').read_bytes())
        parent = BASE/prior['label']
        need(sha(parent/'inputs.json') == prior['frozen'] and sha(parent/'proof/stream.json') == prior['trace'],
             'Frozen transfer source differs')
        expected = json.loads((parent/'inputs.json').read_bytes())
        for src in (HERE/'launch.py', HERE/'unwind.py', HERE/'witness.py', PRE/'EVIDENCE.json'):
            expected[str(src.relative_to(ROOT))] = sha(src)
        need(pins == expected and all(sha(path/'inputs'/pin) == sha(ROOT/name) == pin for name, pin in pins.items()),
             'Unfrozen runtime or drift')
        need(d['mode'] == 'native-reset' and not d['hardware'] and not d['physical_irqs'] and
             d['wire_count'] == 23 and sha(wire) == prior['wire'] and d['source_lock'] == lock and
             d['parked'] == [1]*8 and not any(d['drain_state']) and r['prefix'] == prior['trace'],
             'Transcript, firmware reset, or owner does not match')
        need(r['profile'] == profile and (r['mcu_error'], r['pci_error'], r['reprobe']) == (rc, rc, -16)
             and not r['hardware'] and not r['physical_drain'] and r['additional_wire_calls'] == r['close_return'] == 0,
             'Unexpected error result or CLOSE exchange')
        poll = verify_poll(r['poll_events'], mask=7, target=7, timeout_ms=1000, tick_ms=10) if profile == 'chain' else None
        need((poll == dict(reads=101, sleeps=101, success=False) and all(v == 1 for k,v in r['poll_events'] if k == 'read'))
             if profile == 'chain' else not r['poll_events'], 'Wrong delay loop')
        calls = Counter(k for k, _ in r['calls'])
        held = r['retained']
        need(r['poll'] == poll and held['fw_slots'] == held['fw_entries'] == held['fw_leases'] == pending
             and held['queue_count'] == len(d['queues']) == 16 and held['rx_buffers'] == d['verified']['posted_pages'] == 7670
             and held['held'] and not held['rro_open'] and not d['verified']['physical_drains']
             and r['reprobe_services'] == {'mutex_lock':1, 'mutex_unlock':1, 'dev_err_probe':1} and
             r['removed_napi'] == calls['napi_disable'] == calls['__netif_napi_del_locked'] == calls['synchronize_net'] == 11 and
             r['pool_count'] == 12 and calls['devm_free_irq'] == 3 and calls['pci_free_irq_vectors'] == 1 and
             r['native'].count('airoha_npu_wlan_rro_close_session') == 1 and
             not set(r['native']).intersection(('mt7996_mcu_exit', 'mt7996_tx_token_put', 'mt7996_dma_cleanup',
                                                'mt76_npu_queue_cleanup', 'mt76_register_device')),
             'Queue or software teardown witness differs')
        tables = r['provider_table']
        need(list(map(int, tables)) == list(range(560,784,8)) and len(set(tables.values())) == 28
             and tables['664'] == 'airoha_npu_wlan_rro_close_session', 'Missing native provider callbacks')
        manifest = sha(path/'inputs.json')
        need(frozen_hash in (None, manifest) and modules in (None, d['modules']), 'Different test cohorts')
        frozen_hash, modules = manifest, d['modules']
        runs[profile] = dict(label=label, result=sha(raw), wire=sha(wire), transfer_trace=r['prefix'],
                             poll=poll, mcu_error=rc, pci_error=r['pci_error'], reprobe=r['reprobe'], retained=held,
                             callbacks=len(tables), napi_removed=r['removed_napi'], irqs_freed=calls['devm_free_irq'],
                             pools_detached=r['pool_count'], close_return=r['close_return'],
                             new_wire_calls=r['additional_wire_calls'])
    return dict(source_lock=lock, modules=modules, predecessor=PRIOR, frozen_manifest=frozen_hash, runs=runs,
                historical=inspect(), current_board=False, physical_drain=False, current_fit=False)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--chain', default='ready-a')
    p.add_argument('--hold', default='hold-a')
    p.add_argument('out', type=Path)
    args = p.parse_args()
    report = qualify(args.chain, args.hold)
    with args.out.open('x') as f:
        f.write(json.dumps(report, indent=2) + '\n')

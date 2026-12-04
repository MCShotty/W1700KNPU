#!/usr/bin/env python3
"""Portable regression for a receipt created by reader_boot.py --write.

Uses only the standard library and the frozen ingress BOOT.json. This checks
receipt contents, not execution provenance; use reader_boot.py --compare to
rebuild, republish and rerun the eight-hart reset.
"""
import argparse
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import re

EVENT_ID = '632537db6d9a9530274626b4f69efdc7593fa16a04cb5cc8c4f72d9598dcba43'
PARENT_ID = '08eb10bc64deba93e983e1f883a4b4315a7c74ffc707de254ef5f83ccba897a5'


def want(ok, label):
    if not ok:
        raise ValueError(label)


def encoded(row):
    return (json.dumps(row, indent=2, sort_keys=True) + '\n').encode()


def trace_id(events):
    return sha256(json.dumps(events, separators=(',', ':'), sort_keys=True).encode()).hexdigest()


def is_sha(s):
    return isinstance(s, str) and re.fullmatch('[0-9a-f]{64}', s) is not None


def verify(payload, ingress_payload):
    row, old = json.loads(payload), json.loads(ingress_payload)
    want(set(row) == {'schema', 'code', 'data_raw', 'data_published', 'parent_receipt', 'ingress_receipt',
                      'reader', 'coordinator', 'events', 'compared', 'pre_load_symbol_observers_only',
                      'post_load_elf', 'forced_ready', 'admission', 'physical'} and
         row['schema'] == 'rx-reader-raw-reset/v1' and encoded(row) == payload, 'Not a canonical reader receipt')
    events = row['events']
    want(row['parent_receipt'] == old['parent_receipt'] == PARENT_ID and
         row['ingress_receipt'] == sha256(ingress_payload).hexdigest() and
         row['compared'] == old['compared'] == trace_id(events) == EVENT_ID and events == old['events'],
         'Frozen original or ingress event identity changed')
    want(all(is_sha(row[k]) and row[k] != old[k] for k in ('code', 'data_raw', 'data_published')) and
         row['data_raw'] != row['data_published'], 'Raw/loader pair identity missing')
    want(row['pre_load_symbol_observers_only'] is True and row['post_load_elf'] is False and
         row['forced_ready'] is False and row['physical'] is False and
         type(row['admission']) is int and row['admission'] == 0, 'Invalid reset scope or admission')

    c = row['coordinator']
    want(set(c) == {'hart', 'reset_pc', 'parked', 'discovered', 'queried', 'version_after_discover',
                    'plan_sha256', 'identity_sha256'} and c['hart'] == 0 and c['reset_pc'] == '0x8400420a' and
         c['parked'] == 1 and c['discovered'] is True and c['queried'] is True and
         c['version_after_discover'] == 0x457 and all(is_sha(c[k]) for k in ('plan_sha256', 'identity_sha256')),
         'Hart 0/adoption evidence missing')
    want(events['parked'] == [1]*8 and [c['hart']] + [w['hart'] for w in events['workers']] == list(range(8)) and
         all(w['parked'] == 1 and w['native_entry_sites_observed'][0] == '0x84000000' for w in events['workers']),
         'Lost native hart traces')
    denied, strict = events['fixture_denial'], events['strict_denials']
    want(denied['reads'] == [] and denied['words'] == [0x30, 10, 0] and
         [d['words'] for d in strict] == [[0x10, 1, 1536], [0x12, 1, 1024], [0x1a, 1, 512]] and
         all(d['flags'] == 3 and not d['callbacks'] for d in [denied, *strict]), 'Lost strict denial')

    b = row['reader']
    want(set(b) == {'site', 'entry', 'body_bytes', 'body_sha256', 'detour_sha256', 'helpers'} and
         (b['site'], b['entry']) == (0x8400c284, 0x84054400) and
         type(b['body_bytes']) is int and b['body_bytes'] > 0 and is_sha(b['body_sha256']) and
         b['detour_sha256'] == sha256(bytes.fromhex('6f80c417')).hexdigest(), 'Wrong reader section/detour')
    want(set(b['helpers']) == {'rxr_enqueue', 'rxr_release', 'rxr_diagnostic'} and
         all(set(h) == {'address', 'prefix_sha256'} and type(h['address']) is int and
             0x84000000 <= h['address'] <= 0xffffffff and not h['address'] & 1 and
             is_sha(h['prefix_sha256']) for h in b['helpers'].values()), 'Lost absolute helper bindings')
    return row


def regression(receipt, ingress):
    row = verify(receipt, ingress)
    for mutate in (lambda r: r['events']['workers'].pop(),
                   lambda r: r['events']['strict_denials'][0].update(flags=7),
                   lambda r: r.update(forced_ready=True),
                   lambda r: r.update(data_published=json.loads(ingress)['data_published'])):
        bad = deepcopy(row)
        mutate(bad)
        bad['compared'] = trace_id(bad['events'])  # Reject drift even if the modified trace was rehashed.
        try:
            verify(encoded(bad), ingress)
        except ValueError:
            pass
        else:
            raise AssertionError('Accepted a changed reset receipt')
    try:
        verify(ingress, ingress)
    except ValueError:
        return
    raise AssertionError('Accepted the ingress schema as a reader receipt')


def main():
    here = Path(__file__).resolve().parent
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('receipt', nargs='?', type=Path, default=here / 'READER_BOOT.json')
    ap.add_argument('--ingress', type=Path, default=here.parent / '2026-12-04-rx-staging-ingress/BOOT.json')
    args = ap.parse_args()
    regression(args.receipt.read_bytes(), args.ingress.read_bytes())
    print('Reader receipt regression passed (offline JSON checks)')


if __name__ == '__main__':
    main()

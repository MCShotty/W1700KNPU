"""Inputs shared by the clean W1700K kernel and wireless builds."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / '2026-12-02-npu-module-build'))
import wireless_build as wifi
from kernel_build import ROOT, digest, inventory, link, path_under, replay, require, save, storage
from npu_replay_proof import read_pinned

REFRESH = HERE.parent / '2026-12-02-upstream-dma-heaps'
EVIDENCE = '4c280a063aeece944533aeb130af2dc32c239d517363e11af07d791d8c10d5c0'
PARENT_INPUT = 'b39f2caa14129ab85c3d4cd80eed7b9ff8978ff98bb0b7b6e483133fa1a102e6'
PARENT_RUN = 'refresh-kernel-a'
PREPARED = 'december-sync-9fdf-a/linux-airoha_an7581'
LOCAL_CHECKS = '.local/upstream-refresh-20261202-e'
PROVIDER_POST = '44a71bbe0bbcc6cd5fbb2c412ef746f53a5475a95b8ab789060045ec425b6f66'
LOCK = ROOT / 'firmware/source-lock.json'
EMPTY = hashlib.sha256(b'').hexdigest()


def current_evidence():
    doc, _ = read_pinned(REFRESH / 'EVIDENCE.json', EVIDENCE)
    pin = doc['source']['source_lock_sha256']
    require(digest(LOCK) == pin == doc['target']['lock_sha256'] == doc['firmware']['source_lock_sha256'],
            'Source, target or firmware evidence is for a different lock')
    return dict(source_lock_sha256=pin, build_config_sha256=doc['source']['config_sha256'],
                target_objects=dict(seed_sha256=doc['target']['seed_sha256'],
                                    config_sha256=doc['target']['kernel_config_sha256']),
                firmware_install=doc['firmware'], board_dtb_from_source=dict(dtb_sha256=doc['board']['dtb']),
                source_export=doc['export'], prepared=doc['prepared'])


def transformed(table, rules):
    """Reconstruct the expected current inventory from pinned preimages, including metadata."""
    seen, sha, count = set(), hashlib.sha256(), 0
    with table.open('rb') as f:
        for line in f:
            name, entry = json.loads(line)
            if name in rules:
                new_name, pre, post = rules[name]
                require(name not in seen and entry.get('kind') == 'file' and entry.get('sha256') == pre,
                        'Unexpected baseline inventory entry: ' + name)
                seen.add(name)
                line = (json.dumps([new_name, dict(entry, sha256=post)], sort_keys=True,
                                   separators=(',', ':')) + '\n').encode('ascii')
            sha.update(line)
            count += 1
    require(seen == rules.keys(), 'Missing expected baseline entries')
    return dict(format='w1700k-tree-jsonl-v1', entries=count, sha256=sha.hexdigest())


def source_rules(scope):
    require(not scope['mt76_payload_changes'], 'Unexpected mt76 change')
    maps = {tag: {r['path']: (r['path'], r['before'], r['after']) for r in rows} for tag, rows in
            (('kernel', scope['kernel_files']), ('backports', scope['backports_payload_changes']), ('mt76', []))}
    keys = {
        'kernel': ('68e4f0dd63bfe39c4f299036b5b3e6ef', 'adbf05ee080c3c0dc11946095e899dd7'),
        'backports': ('dee8f7797486fa20cc0e03f0f0000f24', '75c46d74d613296ac4ee7136afe3941a'),
        'mt76': ('fdb1c74cc9038c486ac73390bd38af50', 'af2850697420b321e2f44884151020c3')}
    for tag, (before, after) in keys.items():
        suffix = '' if tag == 'kernel' else '_6664517399ebbbc92a37c5bb081b5c53'
        for end in (('', '_check') if tag == 'mt76' else ('',)):
            maps[tag]['.prepared_' + before + suffix + end] = ('.prepared_' + after + suffix + end, EMPTY, EMPTY)
    return maps


def expected_inputs(scope, parent):
    require(scope['from_lock'] == parent['source_lock_sha256'], 'Wrong predecessor source inventory')
    maps = source_rules(scope)
    folder = path_under(link.SCRATCH, PARENT_RUN, directory=True)
    expected = {'toolchain': parent['source_trees']['toolchain']}
    for tag, rules in maps.items():
        table = path_under(folder, tag + '-inputs.jsonl')
        require(digest(table) == parent['source_trees'][tag]['sha256'], 'Historical source inventory drift: ' + tag)
        expected[tag] = transformed(table, rules)
        require(expected[tag]['entries'] == parent['source_trees'][tag]['entries'], 'Wrong entry count')
    return expected


def configuration():
    evidence = current_evidence()
    scope = evidence['prepared']
    lock, _ = read_pinned(LOCK, evidence['source_lock_sha256'])
    parent, _ = read_pinned(link.SCRATCH / PARENT_RUN / 'inputs.json', PARENT_INPUT)
    build = path_under(ROOT, lock['build_directory'], directory=True)
    for checkout, commit in [(build, lock['openwrt']['base']),
                             *((build / 'feeds' / name, row['commit']) for name, row in lock['feeds'].items())]:
        require(subprocess.check_output(['git', '-C', checkout, 'rev-parse', 'HEAD'], text=True).strip() == commit,
                'Mismatched prepared checkout: ' + str(checkout))
    require(digest(build / '.config') == digest(ROOT / 'firmware/build.config') == evidence['build_config_sha256'],
            'OpenWrt config drift')
    for key, checkout in [('openwrt', build), ('luci', build / 'feeds/luci')]:
        for row in lock[key]['changed_files']:
            file = path_under(checkout, row['path'])
            require(digest(file) == row['sha256'] and file.stat().st_mode & 0o777 == int(row['mode'], 8),
                    'Prepared file differs: ' + row['path'])
    base = path_under(link.SCRATCH, PREPARED, directory=True)
    trees = {tag: path_under(base, Path(parent['paths'][tag]).relative_to(Path(parent['paths']['kernel']).parent),
                             directory=True) for tag in ('kernel', 'mt76', 'backports')}
    trees['toolchain'] = path_under(ROOT, parent['paths']['toolchain'], directory=True)
    seed = path_under(ROOT, Path(LOCAL_CHECKS) / 'config-seed')
    require(digest(seed) == evidence['target_objects']['seed_sha256'], 'Kernel configuration seed differs')
    return evidence, lock, build, seed, trees, expected_inputs(scope, parent)

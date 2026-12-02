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

REFRESH = HERE.parent / '2026-12-02-upstream-refresh'
EVIDENCE = 'bb65442b5d4f4fc2b5aa8687fb21f2fef5332989a20b2869a43a84b4a2e1e700'
PARENT_INPUT = 'ca438d4731b64b24e15f0f754f2f934477789a27dc0777352e2063fe687ea447'
PROVIDER_PRE = 'cb727d582c3c420850fbb3140d522656c57b64dedc2f9ba58729cadf6accc10e'
PROVIDER_POST = '44a71bbe0bbcc6cd5fbb2c412ef746f53a5475a95b8ab789060045ec425b6f66'
LOCK = ROOT / 'firmware/source-lock.json'
EMPTY = hashlib.sha256(b'').hexdigest()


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


def expected_inputs(scope, parent):
    source = scope['sources']
    k = source['kernel']
    provider, clock = k['changed_from_december_kernel_input']
    maps = {'kernel': {
        provider: (provider, PROVIDER_PRE, PROVIDER_POST),
        clock: (clock, scope['clock_pre'], scope['clock_post']),
        k['parent_stamp']: (k['active_stamp'], EMPTY, EMPTY)}}
    for tag in ('backports', 'mt76'):
        item = source[tag]
        def stamp(key):
            return '.prepared_' + item[key] + '_' + item['unchanged_config_stamp']
        old, new = stamp('parent_stamp_key'), stamp('active_stamp_key')
        maps[tag] = {old + end: (new + end, EMPTY, EMPTY) for end in
                     (('', '_check') if tag == 'mt76' else ('',))}
        if tag == 'backports':
            row = item['version_label_change']
            maps[tag][row['path']] = (row['path'], row['old_sha256'], row['new_sha256'])
    folder = path_under(link.SCRATCH, 'december-kernel-a', directory=True)
    expected = {'toolchain': parent['source_trees']['toolchain']}
    for tag, rules in maps.items():
        table = path_under(folder, tag + '-inputs.jsonl')
        require(digest(table) == parent['source_trees'][tag]['sha256'], 'Historical source inventory drift: ' + tag)
        expected[tag] = transformed(table, rules)
        require(expected[tag]['entries'] == parent['source_trees'][tag]['entries'], 'Wrong entry count')
    return expected


def configuration():
    evidence, _ = read_pinned(REFRESH / 'EVIDENCE.json', EVIDENCE)
    scope, _ = read_pinned(REFRESH / 'SOURCE-SCOPE.json', evidence['source_scope_sha256'])
    lock, _ = read_pinned(LOCK, evidence['source_lock_sha256'])
    require(scope['source_lock_sha256'] == evidence['source_lock_sha256'], 'Different scope and build lock')
    parent, _ = read_pinned(link.SCRATCH / 'december-kernel-a/inputs.json', PARENT_INPUT)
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
    base = path_under(link.SCRATCH, 'december-upstream-refresh-d/linux-airoha_an7581', directory=True)
    trees = {tag: path_under(base, Path(parent['paths'][tag]).relative_to(Path(parent['paths']['kernel']).parent),
                             directory=True) for tag in ('kernel', 'mt76', 'backports')}
    trees['toolchain'] = path_under(ROOT, parent['paths']['toolchain'], directory=True)
    seed = path_under(ROOT, '.local/upstream-refresh-20261202-c/config-seed')
    require(digest(seed) == evidence['target_objects']['seed_sha256'], 'Kernel configuration seed differs')
    return evidence, lock, build, seed, trees, expected_inputs(scope, parent)

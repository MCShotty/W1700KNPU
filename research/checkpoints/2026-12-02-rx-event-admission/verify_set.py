"""Read back the corrected provider and unchanged Wi-Fi modules against the active source."""
import argparse
from contextlib import redirect_stdout
import hashlib
from itertools import zip_longest
import json
from pathlib import Path
import re
import subprocess
import sys
from types import SimpleNamespace

import link_provider as delta
from npu_replay_proof import read_pinned
from npu_world_stream_host import records

wifi, root, scratch = delta.wifi, delta.ROOT, delta.link.SCRATCH
digest, path_under, require = delta.digest, delta.path_under, delta.require
EMPTY = hashlib.sha256(b'').hexdigest()


def compare_kernel(old_rows, new_rows):
    markers = [[], []]
    modified = []

    def payload(rows, side):
        for name, entry in rows:
            if re.fullmatch(r'\.prepared_[0-9a-f]{32}', name):
                require(entry['kind'] == 'file' and entry['sha256'] == EMPTY, 'Nonempty kernel prepare stamp')
                markers[side].append((name, entry))
            else:
                yield name, entry

    count = 0
    for old, new in zip_longest(payload(old_rows, 0), payload(new_rows, 1)):
        require(old and new and old[0] == new[0], 'Different kernel source roster')
        count += 1
        if old != new:
            name, info = old
            require(name == str(delta.SOURCE) and info.get('sha256') == delta.PRE and
                    new[1] == dict(info, sha256=delta.POST), f'Unexpected kernel source difference: {name}')
            modified.append(name)
    require(modified == [str(delta.SOURCE)] and all(len(rows) == 1 for rows in markers) and
            markers[0][0][1] == markers[1][0][1],
            'Expected one source replacement and one prepare stamp per tree')
    return dict(compared_entries=count, changed=modified, parent_stamp=markers[0][0][0], active_stamp=markers[1][0][0])


def compare_wireless(group, old_rows, new_rows):
    require(group in ('mt76', 'backports'), 'Unknown wireless source tree')

    def split(rows):
        content, stamps = {}, {}
        for name, entry in rows:
            stamp = re.fullmatch(r'\.prepared_([0-9a-f]{32})_([0-9a-f]{32})(_check)?', name)
            if stamp is None:
                require(name not in content, 'Duplicate source path')
                content[name] = entry
                continue
            kind = stamp[3] or ''
            require(kind not in stamps and entry['kind'] == 'file' and entry['sha256'] == EMPTY,
                    'Invalid or duplicate package prepare stamp')
            stamps[kind] = (stamp[1], stamp[2], entry)
        require(set(stamps) == ({'', '_check'} if group == 'mt76' else {''}) and
                all(value == stamps[''] for value in stamps.values()), 'Unexpected package prepare stamp set')
        return content, stamps['']

    before, mark = split(old_rows)
    after, next_mark = split(new_rows)
    require(before == after and mark[1:] == next_mark[1:], group + ' sources or stamp metadata differ')
    return dict(identical_payload_entries=len(before), parent_stamp_key=mark[0], active_stamp_key=next_mark[0],
                unchanged_config_stamp=mark[1])


def compare_inputs(obj, inputs, baseline):
    lock = json.loads((root / 'firmware/source-lock.json').read_bytes())
    delta.delta(baseline, lock)
    new = path_under(root, lock['build_directory'], directory=True)
    old = path_under(root, baseline['build_directory'], directory=True)
    cfg = subprocess.check_output(['git', '-C', root, 'show', delta.BASE_COMMIT + ':firmware/build.config'])
    require(digest(new / '.config') == digest(old / '.config') == digest(root / 'firmware/build.config') ==
            hashlib.sha256(cfg).hexdigest() and
            digest(new / delta.PATCH) == delta.PATCH_SHA, 'Prepared config or provider patch differs')
    for tree, expected in [(new, lock['openwrt']['base']),
                           *((new / 'feeds' / name, row['commit']) for name, row in lock['feeds'].items())]:
        require(subprocess.check_output(['git', '-C', tree, 'rev-parse', 'HEAD'], text=True).strip() == expected,
                'Prepared carrier or feed differs')
    k = delta.link.sources.kernel_path(new, lock['kernel'])
    table = path_under(obj.parent, 'kernel-inputs.jsonl')
    require(digest(table) == inputs['source_trees']['kernel']['sha256'], 'Kernel source inventory drift')
    with table.open('rb') as stream:
        scope = compare_kernel((tuple(json.loads(line)) for line in stream), records(k))
    radios = {'mt76': delta.link.sources.mt76_path(new, lock['mt76']),
              'backports': path_under(k.parent, 'mac80211-regular/backports-7.2', directory=True)}
    wireless = {}
    for group, tree in radios.items():
        table = path_under(obj.parent, group + '-inputs.jsonl')
        require(digest(table) == inputs['source_trees'][group]['sha256'], group + ' source inventory drift')
        with table.open('rb') as stream:
            wireless[group] = compare_wireless(group, (tuple(json.loads(line)) for line in stream), records(tree))
    return dict(kernel=scope, wireless=wireless)


def verify(args):
    obj, inputs, baseline = wifi.parent('december-kernel-a', args.kernel_receipt, delta.INPUTS, delta.BASE_COMMIT)
    active = digest(root / 'firmware/source-lock.json')
    source_scope = compare_inputs(obj, inputs, baseline)
    require(re.fullmatch(r'[a-z][a-z0-9-]{0,39}', args.provider), 'Invalid provider run name')
    pdir = path_under(scratch, args.provider, directory=True)
    result, _ = read_pinned(path_under(pdir, 'provider-result.json'), args.provider_receipt)
    req, _ = read_pinned(path_under(pdir, 'request.json'), result['request_sha256'])
    require(result['originals_rechecked'] is True and result['source_lock_sha256'] == req['source_lock_sha256'] == active
            and result['parent_kernel_receipt_sha256'] == req['kernel_receipt_sha256'] == args.kernel_receipt
            and req['inputs_sha256'] == delta.INPUTS and req['unchanged'] == delta.unchanged(obj)
            and req['old_module'] == digest(obj / delta.MODULE) and req['old_object'] == digest(obj / delta.OBJECT),
            'Provider and original kernel are not the verified pair')
    corrected = path_under(pdir, 'work/airoha_npu.ko')
    require(result['patch_sha256'] == delta.PATCH_SHA and result['postimage_sha256'] ==
            digest(path_under(pdir, Path('work/amended') / delta.SOURCE)) == delta.POST and
            result['object_sha256'] == digest(path_under(pdir, 'work/provider-main.o')) and
            result['module'] == wifi.module(corrected) and result['module']['sha256'] != req['old_module'] and
            result['export_table_sha256'] == digest(obj / 'Module.symvers'), 'Amended module proof differs')
    wargs = SimpleNamespace(kernel='december-kernel-a', kernel_receipt=args.kernel_receipt, kernel_inputs=delta.INPUTS,
                            name=args.radio, source_commit=delta.BASE_COMMIT, verify=args.radio_receipt)
    with redirect_stdout(sys.stderr):
        wifi.verify(wargs)
    rdir = path_under(scratch, args.radio, directory=True)
    radio, _ = read_pinned(path_under(rdir, 'wireless-result.json'), args.radio_receipt)
    require(result['kernel_build_inputs'] == radio['kernel_build_inputs'], 'Different generated kernel headers')
    tables, paths = wifi.products(obj, path_under(rdir, 'work', directory=True))
    require(paths.count(obj / delta.MODULE) == 1, 'Expected one parent provider')
    modules = wifi.check_symbols([corrected if p == obj / delta.MODULE else p for p in paths], tables, baseline['kernel'])
    require(all(row == (result['module'] if name == 'airoha_npu' else radio['linked'][name])
                for name, row in modules.items()), 'Mixed module roster')
    return dict(source_lock_sha256=active, kernel_receipt_sha256=args.kernel_receipt,
                provider_receipt_sha256=args.provider_receipt, radio_receipt_sha256=args.radio_receipt,
                raw_modules={name:row['sha256'] for name,row in modules.items()}, source_scope=source_scope,
                linked_wireless_inputs=radio['source_records'], imports=sum(len(row['imports']) for row in modules.values()),
                vermagic=result['module']['vermagic'], world=False, image=False, hardware=False)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    for field in ('kernel-receipt', 'provider', 'provider-receipt', 'radio', 'radio-receipt'):
        p.add_argument('--' + field, required=True)
    print(json.dumps(verify(p.parse_args()), indent=2))

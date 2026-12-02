"""Compare the refreshed prepared source to the inventories behind the linked module set."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / '2026-12-02-rx-event-admission'))
import verify_set as before

ROOT = before.root
CLOCK = 'drivers/clk/clk-en7523.c'
CLOCK_PRE = '1d0b97a12f63561110e2904238f671b036933458c569feb046e9ff3859061d7f'
WRAPPED = (b'val &= ~(REG_PCIE_XSI0_SEL_MASK | REG_PCIE_XSI1_SEL_MASK |\n'
           b'\t\t REG_USB_PCIE_SEL_MASK);')
INLINE = WRAPPED.replace(b'\n\t\t ', b' ')
PARENT_SET = 'c485f484facd4d5e3b3facd54bb921407bf32d0601b0905b8eb6a08d1e3668fb'
PARENT_COMMIT = 'b41596c18c004a31ea8a4568cbe04b9e74deb504'


def clock_lines(old, new):
    before.require(old.count(WRAPPED) == 1 and new == old.replace(WRAPPED, INLINE),
                   'Upstream clock code differs beyond the selector line wrap')


def backport_label(tree, revision):
    path = before.path_under(tree, 'compat_version')
    before.require(path.read_bytes() == b'compat-wireless-7.2-20-' + revision,
                   'Unexpected backports version label')
    return before.digest(path)


def checked_entry(rows, name, old_sha, new_sha):
    seen = 0
    for key, entry in rows:
        if key == name:
            before.require(entry.get('kind') == 'file' and entry.get('sha256') == new_sha,
                           'Unexpected prepared entry: ' + name)
            entry = dict(entry, sha256=old_sha)
            seen += 1
        yield key, entry
    before.require(seen == 1, 'Expected one prepared entry: ' + name)


def source_scope(directory):
    linked, _ = before.read_pinned(HERE.parent / '2026-12-02-rx-event-admission/LINKED-SET.json', PARENT_SET)
    parent, inputs, _ = before.wifi.parent('december-kernel-a', linked['kernel_receipt_sha256'],
                                            before.delta.INPUTS, before.delta.BASE_COMMIT)
    lockfile = ROOT / 'firmware/source-lock.json'
    lock = json.loads(lockfile.read_bytes())
    build = before.path_under(ROOT, lock['build_directory'], directory=True)
    for tree, pin in [(build, lock['openwrt']['base']),
                      *((build / 'feeds' / n, r['commit']) for n, r in lock['feeds'].items())]:
        actual = subprocess.check_output(['git', '-C', tree, 'rev-parse', 'HEAD'], text=True).strip()
        before.require(actual == pin, 'Prepared Git HEAD differs: ' + str(tree))
    before.require(before.digest(build / '.config') == before.digest(ROOT / 'firmware/build.config'),
                   'Top-level configuration differs')
    trees = {name: before.path_under(directory, Path(inputs['paths'][name]).relative_to(
             Path(inputs['paths']['kernel']).parent), directory=True) for name in ('kernel', 'mt76', 'backports')}
    old = before.path_under(ROOT, Path(inputs['paths']['kernel']) / CLOCK)
    new = before.path_under(trees['kernel'], CLOCK)
    before.require(before.digest(old) == CLOCK_PRE, 'Unexpected pre-refresh clock source')
    clock_lines(old.read_bytes(), new.read_bytes())
    clock_sha = before.digest(new)

    old_rev = subprocess.check_output(['git', '-C', ROOT, 'show', PARENT_COMMIT + ':firmware/overlay/openwrt/version'])
    version = before.path_under(build, 'version')
    version_row, = (row for row in lock['openwrt']['changed_files'] if row['path'] == 'version')
    before.require(before.digest(version) == version_row['sha256'] and version.read_bytes() != old_rev,
                   'Wrong refreshed OpenWrt version')
    old_label = backport_label(before.path_under(ROOT, inputs['paths']['backports'], directory=True), old_rev)
    new_label = backport_label(trees['backports'], version.read_bytes())

    result = {}
    for name, tree in trees.items():
        table = before.path_under(parent.parent, name + '-inputs.jsonl')
        before.require(before.digest(table) == inputs['source_trees'][name]['sha256'], 'Inventory drift: ' + name)
        with table.open('rb') as stream:
            original = (tuple(json.loads(line)) for line in stream)
            actual = before.records(tree)
            if name == 'kernel':
                result[name] = before.compare_kernel(original, checked_entry(actual, CLOCK, CLOCK_PRE, clock_sha))
                result[name]['changed_from_december_kernel_input'] = result[name].pop('changed') + [CLOCK]
            else:
                if name == 'backports':
                    actual = checked_entry(actual, 'compat_version', old_label, new_label)
                result[name] = before.compare_wireless(name, original, actual)
                if name == 'backports':
                    result[name]['identical_payload_entries'] -= 1
                    result[name]['version_label_change'] = dict(path='compat_version', old_sha256=old_label,
                                                                new_sha256=new_label)
    return dict(source_lock_sha256=before.digest(lockfile), compared_linked_set_sha256=PARENT_SET,
                clock_pre=CLOCK_PRE, clock_post=clock_sha, clock_change='line wrap only', sources=result,
                modules_rebuilt_for_this_lock=False, world=False, fit=False, hardware=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel-build-dir', required=True, type=Path)
    location = before.path_under(ROOT, parser.parse_args().kernel_build_dir, directory=True)
    print(json.dumps(source_scope(location), indent=2))

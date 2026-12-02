"""Recreate and check the source-only export across the December 2 UBI2 rebase."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[3]
PARENT = '10308e8d63dbd90810e3cb15e1d3698365d5aa7b'
NEW = 'ff3d7f0d5d02557c8fc15d4eda524de1f5f31bdf'
OFFICIAL = '9fdf81defe107103244874a1fda6f8c7ed5070e1'
PACKAGES = 'd9e0d5664244ee3743b0b588f90c56ff3ff1c2ed'
LUCI = '48f93bd9beb6060f9950b261e494f16f572e1a2b'
BUILDER = 'b110c93e3702ad4c5ce05293198f34715296b4ac'
BYPASS = 'package/kernel/mt76/patches/0007-wifi-mt76-mt7996-bypass-NPU-for-5GHz-when-6GHz-active.patch'
VERSION = b'r38717-merged-ff3d7f0d5d'
LOCK = 'firmware/source-lock.json'
PATCH = 'firmware/patches/openwrt.patch'
CONFIG = 'firmware/build.config'
LABEL = 'firmware/overlay/openwrt/version'


def git(repo, *args, index=None, data=None):
    env = os.environ.copy()
    if index:
        env['GIT_INDEX_FILE'] = str(index)
    return subprocess.run(['git', '-C', repo, *args], env=env, input=data, stdout=subprocess.PIPE,
                          check=True).stdout


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def paths(raw):
    return {os.fsdecode(path) for path in raw.split(b'\0') if path}


def export(repo, write):
    original = {name: git(ROOT, 'show', PARENT + ':' + name) for name in (PATCH, LOCK, CONFIG, LABEL)}
    lock = json.loads(original[LOCK])
    old = lock['openwrt']['base']
    check(hashlib.sha256(original[LOCK]).hexdigest() ==
          'aafd8d59ae6b887569225aca1aa2270936dc280bae611b6439e430780a770d15', 'Wrong parent lock')
    check(git(repo, 'merge-base', NEW, OFFICIAL).decode().strip() == OFFICIAL and
          git(repo, 'merge-base', old, NEW).decode().strip() == lock['official_openwrt_base'],
          'Wrong shared ancestry')
    common = paths(git(repo, 'diff', '--name-only', '--no-renames', '-z', lock['official_openwrt_base'], OFFICIAL))
    carrier = paths(git(repo, 'diff', '--name-only', '--no-renames', '-z', old, NEW))
    check(len(common) == 35 and carrier == common | {BYPASS}, 'Unexpected carrier paths')
    with tempfile.TemporaryDirectory() as td:
        idx = Path(td) / 'index'
        def apply(base, patch):
            git(repo, 'read-tree', base, index=idx)
            git(repo, 'apply', '--cached', '--whitespace=nowarn', '-', index=idx, data=patch)
            return git(repo, 'write-tree', index=idx).decode().strip()
        before = apply(old, original[PATCH])
        check(not (paths(git(repo, 'diff', '--name-only', '--no-renames', '-z', NEW, before)) & common),
              'Prior official changes are not byte/mode identical to the new carrier')
        patch = git(repo, 'diff', '--binary', '--no-renames', '--no-ext-diff', NEW, before,
                    '--', '.', ':(exclude)' + BYPASS)
        after = apply(NEW, patch)
        check(paths(git(repo, 'diff', '--name-only', '--no-renames', '-z', before, after)) == {BYPASS},
              'Project export would drop or add a change beyond the accepted upstream fix')
        check(git(repo, 'show', after + ':' + BYPASS) == git(repo, 'show', NEW + ':' + BYPASS),
              'Carrier bypass was not inherited verbatim')
    rows = lock['openwrt']['changed_files']
    upstream_rows = {row['path']: row for row in rows if row['path'] in common}
    check(len(upstream_rows) == 25, 'Wrong number of now-upstream paths')
    for name, row in upstream_rows.items():
        data = git(repo, 'show', NEW + ':' + name)
        mode = int(git(repo, 'ls-tree', NEW, '--', name).split()[0], 8) & 0o777
        check(hashlib.sha256(data).hexdigest() == row['sha256'] and mode == int(row['mode'], 8),
              'Not safe to remove local pin: ' + name)
    for name in common - upstream_rows.keys():
        check(not git(repo, 'ls-tree', NEW, '--', name), 'Carrier deletion absent: ' + name)
    lock['openwrt']['changed_files'] = [row for row in rows if row['path'] not in common]
    teardown = 'package/kernel/mt76/patches/900-w1700k-integrated-npu.patch'
    overlay_row, = [row for row in rows if row['path'] == teardown]
    old_overlay = overlay_row['sha256']
    new_overlay = hashlib.sha256((ROOT / 'firmware/overlay/openwrt' / teardown).read_bytes()).hexdigest()
    check(old_overlay == '6cddf27d2254bf0adcff48345d10931572051c2ac76dba1b96bd7ce0dffa5ad1' and
          new_overlay == '486a2f76c4484cae323ba354fdc644243cac6bc533285902ab2cfe14feb0d396',
          'Unexpected MT7996 teardown port')
    overlay_row['sha256'] = new_overlay
    version = VERSION + b'\n'
    version_row, = [row for row in rows if row['path'] == 'version']
    version_row['sha256'] = hashlib.sha256(version).hexdigest()
    lock['openwrt'].update(base=NEW, local_head=NEW)
    lock['official_openwrt_base'] = lock['official_openwrt_integrated'] = OFFICIAL
    lock['feeds']['packages']['commit'] = PACKAGES
    lock['feeds']['luci']['commit'] = LUCI
    lock['luci'].update(base=LUCI, local_head=LUCI)
    lock.update(builder_commit=BUILDER, snapshot='ubi2-20261202-ff3d7f0d-checked-npu',
                build_directory='.build/openwrt-ubi2-20261202-ff3d')
    oldlabel = original[LABEL].strip()
    check(original[CONFIG].count(oldlabel) == 1, 'Unexpected config version label')
    expected = {PATCH: patch, LOCK: (json.dumps(lock, indent=2) + '\n').encode(),
                CONFIG: original[CONFIG].replace(oldlabel, VERSION), LABEL: version}
    if write:
        for name in expected:
            check((ROOT / name).read_bytes() == original[name], 'Refusing to overwrite changed ' + name)
        for name, contents in expected.items():
            (ROOT / name).write_bytes(contents)
    for name, contents in expected.items():
        check((ROOT / name).read_bytes() == contents, 'Export differs: ' + name)
    return dict(parent=PARENT, old_carrier=old, new_carrier=NEW, official=OFFICIAL,
                patched_trees=[before, after], changed_between_patched_trees=[BYPASS],
                teardown_overlay=dict(path=teardown, before=old_overlay, after=new_overlay),
                official_files_inherited=len(upstream_rows), official_deletions_inherited=len(common)-len(upstream_rows),
                retained_openwrt=len(lock['openwrt']['changed_files']), retained_luci=len(lock['luci']['changed_files']),
                hashes={name: hashlib.sha256(data).hexdigest() for name, data in expected.items()})


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('carrier_git', type=Path, help='Git repository containing both pinned carrier histories')
    parser.add_argument('--write', action='store_true', help='Rebuild the four generated exports from exact parent bytes')
    args = parser.parse_args()
    print(json.dumps(export(args.carrier_git.resolve(), args.write), indent=2))

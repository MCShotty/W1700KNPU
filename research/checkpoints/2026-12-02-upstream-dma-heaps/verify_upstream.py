"""Read back official changes, retained board work and enabled selections from a fresh checkout."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess

ROOT = Path(__file__).resolve().parents[3]
PARENT = 'b8225dd9616b4330b8e2f40fddc544b30fb5f0b1'


def git(repo, *args):
    return subprocess.check_output(['git', '-C', repo, *args])


def require(ok, message):
    if not ok:
        raise ValueError(message)


def changed(repo, before, after):
    require(subprocess.run(['git', '-C', repo, 'merge-base', '--is-ancestor', before, after]).returncode == 0,
            'Missing upstream ancestry (fetch enough history)')
    raw = git(repo, 'diff', '--name-only', '--no-renames', '-z', before, after)
    return [os.fsdecode(p) for p in raw.split(b'\0') if p]


def upstream_files(repo, checkout, tip, names):
    live = {}
    for row in git(repo, 'ls-tree', '-rz', tip, '--', *names).split(b'\0'):
        if row:
            meta, path = row.split(b'\t', 1)
            mode, kind, oid = meta.split()
            require(kind == b'blob' and mode in (b'100644', b'100755'), 'Unexpected upstream file type')
            live[os.fsdecode(path)] = (int(mode, 8), oid)
    for name in names:
        path = checkout / name
        if name not in live:
            require(not os.path.lexists(path), 'Upstream deletion missing: ' + name)
            continue
        mode, oid = live[name]
        require(path.lstat().st_mode == mode and path.read_bytes() == git(repo, 'cat-file', 'blob', oid),
                'Upstream contents or mode differ: ' + name)
    return dict(paths=len(names), present=len(live), deleted=len(names) - len(live))


def selected(data):
    return dict(line.split('=', 1) for line in data.splitlines() if line.startswith('CONFIG_'))


def verify(official):
    lockfile = ROOT / 'firmware/source-lock.json'
    lock = json.loads(lockfile.read_bytes())
    parent = json.loads(git(ROOT, 'show', PARENT + ':firmware/source-lock.json'))
    build = ROOT / lock['build_directory']
    tip = lock['official_openwrt_integrated']
    base = lock['official_openwrt_base']
    require(lock['openwrt']['base'] == parent['openwrt']['base'] == git(build, 'rev-parse', 'HEAD').decode().strip()
            and base == parent['official_openwrt_base'], 'Wrong board base')
    last = changed(official, parent['official_openwrt_integrated'], tip)
    full = upstream_files(official, build, tip, changed(official, base, tip))

    previous = {r['path']: r for r in parent['openwrt']['changed_files']}
    current = {r['path']: r for r in lock['openwrt']['changed_files']}
    require(set(current) - set(previous) == set(last) and not set(previous) - set(current) and
            {n for n in previous if previous[n] != current[n]} == {'version'}, 'Unexpected export change')
    for n, row in current.items():
        p = build / n
        require(p.is_file() and not p.is_symlink() and stat.S_IMODE(p.stat().st_mode) == int(row['mode'], 8)
                and hashlib.sha256(p.read_bytes()).hexdigest() == row['sha256'], 'Export drift: ' + n)
    for key in ('luci', 'component_sources', 'kernel', 'mt76', 'builder_commit', 'board'):
        require(parent[key] == lock[key], 'Unexpected board change: ' + key)
    feeds = {k: git(build / 'feeds' / k, 'rev-parse', 'HEAD').decode().strip() for k in lock['feeds']}
    require(feeds == {k: v['commit'] for k, v in lock['feeds'].items()}, 'Feed revision drift')
    for label, recipe in [('official', git(official, 'show', tip + ':package/kernel/mt76/Makefile')),
                          ('board', (build / 'package/kernel/mt76/Makefile').read_bytes())]:
        require(re.findall(rb'^PKG_SOURCE_VERSION:=(\w+)$', recipe, re.M) == [lock['mt76'].encode()],
                label + ' mt76 pin differs')
    cfg = (build / '.config').read_bytes()
    require(cfg == (ROOT / 'firmware/build.config').read_bytes(), 'Tracked config is not the defconfig result')
    a, b = selected(git(ROOT, 'show', PARENT + ':firmware/build.config').decode()), selected(cfg.decode())
    require(a.keys() == b.keys() and {k for k in a if a[k] != b[k]} == {'CONFIG_VERSION_CODE'}
            and b['CONFIG_VERSION_CODE'].strip('"') == (build / 'version').read_text().strip(), 'Board selection drift')
    return dict(official=tip, base=base, official_tree_readback=full, incremental_files=last, feeds=feeds,
                locked_openwrt_paths=len(current), enabled_or_valued_options=len(b), selection_change='CONFIG_VERSION_CODE',
                source_lock_sha256=hashlib.sha256(lockfile.read_bytes()).hexdigest(),
                config_sha256=hashlib.sha256(cfg).hexdigest())


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('official', type=Path, help='OpenWrt Git repository containing the pinned history')
    print(json.dumps(verify(parser.parse_args().official), indent=2))

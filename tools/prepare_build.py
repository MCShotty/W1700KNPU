#!/usr/bin/env python3
"""Materialize the pinned firmware source, without building or flashing."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def run(*args, cwd=None):
    subprocess.run(args, cwd=cwd, check=True)


def checkout(url, commit, dest):
    if dest.exists():
        raise RuntimeError(f'Refusing to overwrite {dest}')
    dest.mkdir(parents=True)
    run('git', 'init', str(dest))
    run('git', 'remote', 'add', 'origin', url, cwd=dest)
    run('git', 'fetch', '--depth=1', 'origin', commit, cwd=dest)
    run('git', 'checkout', '--detach', 'FETCH_HEAD', cwd=dest)


def import_carrier(dest, source):
    """Copy only absent, hash-pinned regular files. Never check out the old fork."""
    commit = source['commit']
    if len(commit) != 40 or any(c not in '0123456789abcdef' for c in commit):
        raise ValueError('Invalid board carrier commit')
    if subprocess.run(['git', 'cat-file', '-e', commit + '^{commit}'], cwd=dest,
                      stderr=subprocess.DEVNULL).returncode:
        run('git', 'fetch', '--no-tags', '--no-write-fetch-head', '--depth=1',
            source['url'], commit, cwd=dest)
    for entry in source['files']:
        name = entry['path']
        path = dest / name
        if (Path(name).parts[:1] not in (('target',), ('package',)) or '..' in Path(name).parts or
                path.resolve() != dest.resolve() / name or entry['mode'] not in ('0o644', '0o755')):
            raise ValueError(f'Invalid board carrier path or mode: {name}')
        data = subprocess.check_output(['git', 'cat-file', 'blob', f'{commit}:{name}'], cwd=dest)
        if hashlib.sha256(data).hexdigest() != entry['sha256']:
            raise ValueError(f'Board carrier source hash mismatch: {name}')
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('xb') as f:
            f.write(data)
        path.chmod(int(entry['mode'], 8))


def r6_overlay_directories(overlay, dest, lock):
    """Identify parents of public, pinned r6 overlay files in the prepared tree."""
    if lock.get('tx8_revision') != 'r6':
        return ()
    source, target = overlay.resolve(), dest.resolve()
    parents = set()
    for entry in lock['openwrt']['changed_files']:
        name = Path(entry['path'])
        if name.is_absolute() or '..' in name.parts:
            raise ValueError('Invalid r6 overlay path')
        if name.parts[:1] not in (('files',), ('package',), ('target',)):
            continue
        if entry['mode'] not in ('0o644', '0o755') or not (source / name).is_file():
            continue
        if (source / name).resolve() != source / name:
            raise ValueError(f'Aliased r6 overlay file: {name}')
        parents.update(parent for parent in name.parents if parent.parts)
    directories = [target / parent for parent in sorted(parents)]
    for directory in directories:
        if directory.resolve() != directory or not directory.is_dir():
            raise ValueError(f'Missing or aliased r6 overlay directory: {directory}')
    return directories


def apply(label, dest, lock):
    if label == 'openwrt' and 'carrier_sources' in lock:
        import_carrier(dest, lock['carrier_sources'])
    patch = ROOT / 'firmware/patches' / f'{label}.patch'
    run('git', 'apply', '--check', str(patch), cwd=dest)
    run('git', 'apply', str(patch), cwd=dest)
    overlay = ROOT / 'firmware/overlay' / label
    if overlay.exists():
        shutil.copytree(overlay, dest, dirs_exist_ok=True)
        if label == 'openwrt':
            # Git tracks file modes, not directory permissions. copytree
            # propagates a private checkout's 0700 even with umask 022.
            # Never chmod the workspace, file contents or unrelated paths.
            for directory in r6_overlay_directories(overlay, dest, lock):
                directory.chmod(0o755)
    for component in lock.get('component_sources', []):
        if component['tree'] != label:
            continue
        source = (ROOT / component['source']).resolve()
        target = (dest / component['destination']).resolve()
        if not source.is_relative_to((ROOT / 'firmware/npu').resolve()) or not target.is_relative_to(dest.resolve()):
            raise RuntimeError('Component path escapes its source/build tree')
        if hashlib.sha256(source.read_bytes()).hexdigest() != component['sha256']:
            raise RuntimeError(f'Component source hash mismatch: {component["source"]}')
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
        target.chmod(int(component['mode'], 8))
    for entry in lock[label]['changed_files']:
        path = dest / entry['path']
        if hashlib.sha256(path.read_bytes()).hexdigest() != entry['sha256']:
            raise RuntimeError(f'Source hash mismatch: {label}/{entry["path"]}')
        path.chmod(int(entry['mode'], 8))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--destination', type=Path)
    args = parser.parse_args()
    lock = json.loads((ROOT / 'firmware/source-lock.json').read_text())
    destination = (args.destination or ROOT / lock.get('build_directory', '.build/openwrt')).resolve()
    if not destination.is_relative_to((ROOT / '.build').resolve()):
        raise RuntimeError('Build workspace must remain beneath this repository/.build')
    fs = subprocess.check_output(['stat', '-f', '-c', '%T', str(ROOT)], text=True).strip()
    if fs in {'9p', 'drvfs', 'fuseblk', 'ntfs', 'ntfs3'}:
        raise RuntimeError('OpenWrt build requires native Linux filesystem, not NTFS/DrvFS')
    checkout(lock['openwrt']['url'], lock['openwrt']['base'], destination)
    apply('openwrt', destination, lock)
    # Local LuCI commits are represented in the cumulative patch, not fetchable upstream.
    for name, feed in lock['feeds'].items():
        commit = lock['luci']['base'] if name == 'luci' else feed['commit']
        checkout(feed['url'], commit, destination / 'feeds' / name)
    apply('luci', destination / 'feeds/luci', lock)
    run('./scripts/feeds', 'update', '-i', cwd=destination)
    if lock.get('tx8_revision') == 'r6':
        # The optional Qt 5 and 6 GUI menus in this video feed have
        # recursive dependencies. Only the following video libraries
        # are referenced by the non-GUI package indexes for this board.
        for feed in lock['feeds']:
            packages = ('libva', 'libmesa', 'libwayland', 'libgraphene') if feed == 'video' else ('-a',)
            run('./scripts/feeds', 'install', '-p', feed, *packages, cwd=destination)
    else:
        run('./scripts/feeds', 'install', '-a', cwd=destination)
    shutil.copy2(ROOT / 'firmware/build.config', destination / '.config')
    run('make', 'defconfig', cwd=destination)
    print(f'Prepared and source-hash-verified: {destination}')
    print('Build with a Linux-only PATH; no image has been built or flashed by this tool.')


if __name__ == '__main__':
    # Kernel/Prepare preserves modes from checked-out overlay sources.
    os.umask(0o022)
    main()

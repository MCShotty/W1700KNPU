#!/usr/bin/env python3
"""Export an isolated TX8 development tree with its own package and lock."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
RECIPE = 'package/firmware/linux-firmware/airoha.mk'
PROVIDER = '9999-w1700k-zzz-live-rro.patch'


def candidate(root):
    lock = (root / 'firmware/source-lock.json').read_bytes()
    spec = json.loads((root / 'firmware/tx8.json').read_bytes())
    if (spec['parent'] != sha256(lock).hexdigest() or
            spec['production_selected'] is not False or spec['physical'] is not False):
        raise ValueError('Expected the pinned TX7 parent and an offline TX8 candidate')
    return spec


def substitute(path, old, new):
    text = path.read_text()
    if text.count(old) != 1:
        raise ValueError(f'Unexpected parent input in {path}')
    path.write_text(text.replace(old, new))


def select(root):
    spec = candidate(root)
    directory = root / 'firmware'
    pin = directory / 'source-lock.json'
    lock = json.loads(pin.read_bytes())
    patch = (directory / 'tx8' / PROVIDER).read_bytes()
    if sha256(patch).hexdigest() != spec['provider_patch_sha256']:
        raise ValueError('TX8 provider patch differs from the candidate lock')
    version = directory / 'overlay/openwrt/version'
    cfg = directory / 'build.config'
    substitute(cfg, version.read_text().strip(), spec['version'])
    if sha256(cfg.read_bytes()).hexdigest() != spec['config_sha256']:
        raise ValueError('Unexpected TX8 config')
    version.write_text(spec['version'] + '\n')
    substitute(directory / 'patches/openwrt.patch', '$(PKG_RELEASE)-r3', '$(PKG_RELEASE)-r5')
    relative = 'target/linux/airoha/patches-6.18/' + PROVIDER
    output = directory / 'overlay/openwrt' / relative
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open('xb') as f:
        f.write(patch)
    lock['openwrt']['changed_files'].append(dict(path=relative, mode='0o644',
                                           sha256=spec['provider_patch_sha256']))
    changed = {row['path']: row for row in lock['openwrt']['changed_files']}
    changed['version']['sha256'] = sha256(version.read_bytes()).hexdigest()
    changed[RECIPE]['sha256'] = spec['recipe_sha256']
    for key in ('snapshot', 'build_directory', 'checked_npu_pair'):
        lock[key] = spec[key]
    lock.update(checked_npu_first_start='tx8', parent_source_lock=spec['parent'],
                production_selected=False, physical=False)
    pin.write_text(json.dumps(lock, indent=2) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--destination', type=Path, default=ROOT / '.build/tx8-candidate')
    out = parser.parse_args().destination.resolve()
    if not out.is_relative_to(ROOT / '.build') or out == ROOT / '.build':
        parser.error('Use a fresh subdirectory under .build')
    rev = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    out.mkdir(parents=True, exist_ok=False)
    # Export only tracked build sources. Never inherit private images, build
    # products, signing material, local configuration or prior receipts.
    with subprocess.Popen(['git', 'archive', rev, 'firmware', 'tests', 'tools',
                           'research/checkpoints', 'AGENTS.md', '.gitignore'],
                          cwd=ROOT, stdout=subprocess.PIPE) as archive:
        subprocess.run(['tar', '-x', '-C', out], stdin=archive.stdout, check=True)
        if archive.wait():
            raise RuntimeError('Incomplete source export')
    select(out)
    print(f'TX8 candidate exported from {rev} to {out}')


if __name__ == '__main__':
    main()

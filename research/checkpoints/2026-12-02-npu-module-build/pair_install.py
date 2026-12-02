"""Exercise the actual synced package install rule with a private checked pair."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

from kernel_build import ROOT, digest, link, path_under, require
from build_firmware import selected_build, stage_checked_pair
from npu_replay_proof import read_pinned
import npu_image

NAMES = {'CODE.bin': 'en7581_MT7996_npu_rv32.bin', 'DATA.bin': 'en7581_MT7996_npu_data.bin',
         'manifest.json': 'w1700k-npu-pair.json'}


def install(build, bins, dest):
    dest.mkdir()
    argv = [ROOT / link.BWRAP, '--unshare-all', '--die-with-parent', '--ro-bind', '/', '/',
            '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp', '--overlay-src', build,
            '--tmp-overlay', build, '--ro-bind', bins, build / 'bin', '--bind', dest, dest,
            '/usr/bin/make', '-r', '-s', '--no-print-directory', '-C', build / 'package/firmware/linux-firmware',
            'TOPDIR=' + str(build), 'W1700K_TEST_ROOTFS=' + str(dest),
            '--eval', 'npu-check-install: ; $(call Package/airoha-en7581-mt7996-npu-firmware/install,$(W1700K_TEST_ROOTFS))',
            'npu-check-install']
    return subprocess.run(argv, env=dict(PATH='/usr/local/bin:/usr/bin:/bin', HOME='/tmp', LC_ALL='C'),
                          stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)


def check(pair, pin):
    build = selected_build(ROOT)
    source = path_under(ROOT, pair, directory=True)
    manifest, _ = read_pinned(path_under(source, 'manifest.json'), pin)
    require(set(manifest['host_inputs']) == set(manifest['host_files']) and
            all(digest(path_under(ROOT, n)) == h for n, h in manifest['host_inputs'].items()),
            'Checked host companion differs')
    lock = json.loads((ROOT / 'firmware/source-lock.json').read_bytes())
    recipes = ('package/firmware/linux-firmware/Makefile', 'package/firmware/linux-firmware/airoha.mk')
    expected = {row['path']: row['sha256'] for row in lock['openwrt']['changed_files']}
    require(all(digest(path_under(build, n)) == expected[n] for n in recipes), 'Package recipe differs')
    with TemporaryDirectory(prefix='december-fw-install-', dir=ROOT / '.local') as tmp:
        temp = Path(tmp)
        copy = temp / 'bin/checked-source'
        copy.mkdir(parents=True)
        for name in NAMES:
            shutil.copyfile(path_under(source, name), copy / name)
        stage_checked_pair(temp, copy, 'package-check')
        dest = temp / 'firmware-root'
        got = install(build, temp / 'bin', dest)
        require(got.returncode == 0, 'Selected package rule failed: ' + got.stderr[-1500:])
        installed = dest / 'lib/firmware/airoha'
        require({p.name for p in installed.iterdir()} == set(NAMES.values()), 'Wrong installed firmware roster')
        hashes = {target: digest(path_under(installed, target)) for target in NAMES.values()}
        require(all(hashes[target] == digest(source / name) for name, target in NAMES.items()),
                'Package installed different bytes')
        npu_image.validate((installed / NAMES['CODE.bin']).read_bytes(), (installed / NAMES['DATA.bin']).read_bytes(),
                           json.loads((installed / NAMES['manifest.json']).read_bytes()))
        broken = temp / 'missing-data/npu-checked'
        broken.mkdir(parents=True)
        for name in ('CODE.bin', 'manifest.json'):
            shutil.copyfile(copy / name, broken / NAMES[name])
        negative = temp / 'refusal-root'
        refused = install(build, broken.parent, negative)
        require(refused.returncode != 0 and NAMES['DATA.bin'] in refused.stderr and
                not (negative / 'lib/firmware/airoha' / NAMES['DATA.bin']).exists(),
                'Missing checked DATA did not fail at its package input')
    return dict(source_lock_sha256=digest(ROOT / 'firmware/source-lock.json'), manifest_sha256=pin,
                input_files=len(manifest['inputs']), host_files=len(manifest['host_inputs']),
                hooks=len(manifest['hooks']), components=len(manifest['components']), installed=hashes,
                rejected_missing_data=True, rebuilt_pair=False, apk_built=False, image=False, hardware=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pair', required=True, type=Path)
    parser.add_argument('--manifest-pin', required=True)
    args = parser.parse_args()
    print(json.dumps(check(args.pair, args.manifest_pin), indent=2))

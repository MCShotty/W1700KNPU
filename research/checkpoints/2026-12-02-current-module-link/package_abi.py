"""Generate the package-manager kernel ABI with OpenWrt's own target configure rule."""
import argparse
import hashlib
import re
from pathlib import Path

from apk_stage import new_work, run_make, tools_for_build
from refresh_inputs import EVIDENCE, HERE, LOCK, REFRESH, ROOT, configuration, digest, inventory, path_under, require, save
from npu_replay_proof import read_pinned


def abi_from_set(raw):
    enabled = sorted(line for line in raw.splitlines() if re.search(b'=[ym]', line))
    require(enabled, 'No enabled symbols in kernel configuration')
    # MD5 is the OpenWrt package ABI identifier, not the integrity check for our receipt.
    return hashlib.md5(b''.join(line + b'\n' for line in enabled)).hexdigest()


def native(name):
    evidence, lock, build, seed, trees, _ = configuration()
    work = new_work(ROOT / '.local/npu-current-package-stage', name)
    meta, obj = work / 'kernel-meta', work / 'headers-obj'
    meta.mkdir()
    obj.mkdir()
    tc, host = tools_for_build()
    require(not (build / 'files/etc/vermagic.txt').exists(),
            'Upstream buildbot package ABI override must be qualified separately')
    argv = ['/usr/bin/make', '-r', '-j1', '--no-print-directory', '-C', str(build / 'target/linux/airoha'),
            '-f', 'Makefile', '-f', str(HERE / 'package.mk'), 'TOPDIR=' + str(build), 'TARGET_BUILD=1',
            'SUBTARGET=an7581', 'BOARD=airoha', 'STAGING_DIR_HOST=' + str(host),
            'KERNEL_BUILD_DIR=' + str(work / 'kbase'), 'LINUX_DIR=' + str(meta), 'MKHASH=' + str(host / 'bin/mkhash'),
            f'KERNEL_MAKE=/usr/bin/make -j1 -C {trees["kernel"]} O={obj} ARCH=arm64 CROSS_COMPILE={tc}/bin/aarch64-openwrt-linux-musl-',
            'npu-package-abi']
    run_make(build, work, argv, 'native-configure')
    require(digest(meta / '.config.old') == digest(seed), 'Native package seed differs from the reviewed kernel input')
    final = path_under(meta, '.config.set')
    magic = (meta / '.vermagic').read_text().strip()
    require(re.fullmatch(r'[0-9a-f]{32}', magic) and magic == abi_from_set(final.read_bytes()) and
            digest(meta / '.config') == digest(final) and digest(LOCK) == evidence['source_lock_sha256'],
            'Native package ABI or configuration drift')
    headers = path_under(meta, 'user_headers/include', directory=True)
    require((headers / 'linux/version.h').is_file() and (headers / 'asm/unistd.h').is_file(),
            'Target configure did not actually install the ARM64 UAPI headers')
    result = dict(source_lock_sha256=digest(LOCK), seed_sha256=digest(seed), config_set_sha256=digest(final),
                  kernel_release=lock['kernel'], package_kernel_abi=magic, uapi=inventory(headers),
                  recipe_headers={p:digest(build / p) for p in ('include/kernel-defaults.mk','include/kernel.mk',
                                'include/target.mk','target/linux/airoha/Makefile')},
                  buildbot_override=False, kernel_elf_vermagic_is_separate=True)
    save(work / 'result.json', result)
    print('Native package kernel ABI:', magic, 'receipt:', digest(work / 'result.json'))


def verify(name, pin):
    e, _ = read_pinned(REFRESH / 'EVIDENCE.json', EVIDENCE)
    work = path_under(ROOT / '.local/npu-current-package-stage', name, directory=True)
    record, _ = read_pinned(path_under(work, 'result.json'), pin)
    old = path_under(work, 'kernel-meta/.config.old')
    config = path_under(work, 'kernel-meta/.config.set')
    native_abi = path_under(work, 'kernel-meta/.vermagic').read_text().strip()
    lock, _ = read_pinned(LOCK, e['source_lock_sha256'])
    checkout = path_under(ROOT, lock['build_directory'], directory=True)
    require(record['source_lock_sha256'] == digest(LOCK) == e['source_lock_sha256'] and
            record['seed_sha256'] == digest(old) == e['target_objects']['seed_sha256'] and
            record['config_set_sha256'] == digest(config) and record['package_kernel_abi'] ==
            abi_from_set(config.read_bytes()) == native_abi and record['buildbot_override'] is False and
            not (checkout / 'files/etc/vermagic.txt').exists() and record['kernel_release'] == lock['kernel'] and
            record['recipe_headers'] == {p:digest(path_under(checkout, p)) for p in
                ('include/kernel-defaults.mk', 'include/kernel.mk', 'include/target.mk','target/linux/airoha/Makefile')} and
            record['uapi'] == inventory(path_under(work, 'kernel-meta/user_headers/include', directory=True)),
            'Kernel package ABI receipt disagrees with source or config')
    return native_abi


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--name', required=True)
    p.add_argument('--verify')
    a = p.parse_args()
    if a.verify:
        print(verify(a.name, a.verify))
    else:
        native(a.name)

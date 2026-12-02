"""Build matched kernel exports for the December source lock, offline and out of tree."""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
import link_npu_successor as link
import npu_storage_budget as storage
import npu_successor_replay as replay
from npu_replay_proof import digest, path_under, require
from npu_world_stream_host import capture, inventory, save


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('name')
    args = parser.parse_args()
    scratch = link.SCRATCH
    run = link.output_name(scratch, args.name)
    sync = ROOT / 'research/checkpoints/2026-12-02-upstream-sync/EVIDENCE.json'
    pins = json.loads(sync.read_bytes())
    expected = pins['validation']
    lockpath = ROOT / 'firmware/source-lock.json'
    require(digest(lockpath) == expected['source_lock_sha256'], 'Unexpected firmware source lock')
    lock = json.loads(lockpath.read_bytes())
    build = path_under(ROOT, lock['build_directory'], directory=True)
    config = path_under(ROOT, '.local/upstream-sync-20261202/kbuild/.config')
    require(digest(config) == expected['kbuild_config_sha256'] and
            digest(build / '.config') == expected['build_config_sha256'], 'Config differs')
    require(subprocess.check_output(['git', '-C', build, 'rev-parse', 'HEAD'], text=True).strip()
            == lock['openwrt']['base'], 'Carrier differs')
    kernel = link.sources.kernel_path(build, lock['kernel'])
    mt76 = link.sources.mt76_path(build, lock['mt76'])
    backports = path_under(kernel.parent, 'mac80211-regular/backports-7.2', directory=True)
    toolchain = path_under(ROOT, '.build/merged-openwrt/staging_dir/toolchain-aarch64_cortex-a53_gcc-14.4.0_musl',
                           directory=True)
    trees = dict(kernel=kernel, mt76=mt76, backports=backports, toolchain=toolchain)
    for label, tree in (('openwrt', build), ('luci', build / 'feeds/luci')):
        for row in lock[label]['changed_files']:
            p = path_under(tree, row['path'])
            require(digest(p) == row['sha256'] and p.stat().st_mode & 0o777 == int(row['mode'], 8),
                    'Prepared file differs: ' + row['path'])
    for name, row in link.sources.component_paths(lock).items():
        require(digest(path_under(kernel, name)) == row['sha256'], 'Kernel component differs: ' + name)
    with ExitStack() as held:
        replay.acquire_writers(held)
        replay.scratch_mount()
        budget = link.admission(scratch)
        free = shutil.disk_usage(scratch)
        budget['kernel_output'] = storage.evaluate(
            dict(host=storage.windows_query('W1700K-BuildScratch-20261021'),
                 guest=dict(free_bytes=free.free, total_bytes=free.total)),
            dict(snapshot=0, cache=0, overlay=0, output=12 << 30, margin=12 << 30))
        require(budget['kernel_output']['passed'], 'Insufficient kernel output reserve')
        run.mkdir()
        obj = run / 'kbuild'
        obj.mkdir()
        save(run / 'admission.json', budget)
        before = {label: capture(tree, run / (label + '-inputs.jsonl')) for label, tree in trees.items()}
        shutil.copyfile(config, obj / '.config')
        prefix = str(toolchain / 'bin/aarch64-openwrt-linux-musl-')
        env = dict(PATH='/usr/local/bin:/usr/bin:/bin', HOME='/tmp', LC_ALL='C', ARCH='arm64',
                   STAGING_DIR=str(toolchain.parent), CROSS_COMPILE=prefix,
                   KBUILD_BUILD_TIMESTAMP='2026-12-02 00:00:00 UTC', KBUILD_BUILD_USER='openwrt',
                   KBUILD_BUILD_HOST='w1700k', KBUILD_BUILD_VERSION='1')
        argv = [str(ROOT / link.BWRAP), '--unshare-all', '--die-with-parent', '--ro-bind', '/', '/',
                '--bind', str(obj), str(obj), '--tmpfs', '/tmp', '--proc', '/proc', '--dev', '/dev',
                '/usr/bin/make', '-C', str(kernel), 'O=' + str(obj), '-j1']
        save(run / 'inputs.json', dict(source_lock_sha256=digest(lockpath), config_sha256=digest(config),
             source_trees=before, paths={k: str(v) for k, v in trees.items()}, argv=argv, env=env,
             script_sha256=digest(Path(__file__)), sync_evidence_sha256=digest(sync),
             invocation=os.environ.get('INVOCATION_ID')))
        with (run / 'build.log').open('xb') as log:
            for targets in (['olddefconfig'], ['vmlinux', 'modules']):
                subprocess.run(argv + targets, env=env, stdin=subprocess.DEVNULL, stdout=log,
                               stderr=subprocess.STDOUT, check=True, timeout=10800)
                require(digest(obj / '.config') == expected['kbuild_config_sha256'], 'Kconfig drift')
        require(all(inventory(tree) == before[label] for label, tree in trees.items()),
                'One of the source trees or the toolchain changed during the build')
        names = ('vmlinux', 'Module.symvers', 'modules.order', 'drivers/net/ethernet/airoha/airoha_npu.ko',
                 'drivers/net/ethernet/airoha/airoha-eth.ko')
        outputs = {name: digest(path_under(obj, name)) for name in names}
        exports = {row.split()[1] for row in (obj / 'Module.symvers').read_text().splitlines()}
        require(link.NEW_EDGES <= exports, 'Fresh kernel is missing queue-owner exports')
        require((obj / 'include/config/kernel.release').read_text().strip() == lock['kernel'],
                'Kernel release differs from source lock')
        save(run / 'kernel-result.json', dict(inputs_sha256=digest(run / 'inputs.json'),
             outputs=outputs, export_names=len(exports), source_rechecked=True, world=False, hardware=False))
        print('Verified fresh kernel exports: ' + str(run / 'kernel-result.json'), flush=True)


if __name__ == '__main__':
    main()

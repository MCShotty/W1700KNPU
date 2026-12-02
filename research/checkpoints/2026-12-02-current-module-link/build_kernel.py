"""Build vmlinux and both in-tree drivers from a clean output on the refreshed source lock."""
import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import shutil
import subprocess

from refresh_inputs import EVIDENCE, HERE, LOCK, ROOT, configuration, digest, inventory, link, path_under, replay, require, save, storage, wifi
from kernel_build import capture


def build(name):
    with ExitStack() as held:
        replay.acquire_writers(held)
        replay.scratch_mount()
        budget = link.admission(link.SCRATCH)
        free = shutil.disk_usage(link.SCRATCH)
        budget['output'] = storage.evaluate(dict(host=storage.windows_query('W1700K-BuildScratch-20261021'),
                                            guest=dict(free_bytes=free.free, total_bytes=free.total)),
                                            dict(snapshot=0, cache=0, overlay=0, output=12 << 30, margin=12 << 30))
        require(budget['output']['passed'], 'Insufficient space for a fresh kernel')
        evidence, lock, _, seed, trees, expected = configuration()
        run = link.output_name(link.SCRATCH, name)
        run.mkdir()
        obj = run / 'kbuild'
        obj.mkdir()
        save(run / 'admission.json', budget)
        before = {tag: capture(tree, run / (tag + '-inputs.jsonl')) for tag, tree in trees.items()}
        require(before == expected, 'Refreshed sources or toolchain differ from reviewed inventories')
        shutil.copyfile(seed, obj / '.config')
        tc = trees['toolchain']
        env = dict(PATH='/usr/local/bin:/usr/bin:/bin', HOME='/tmp', LC_ALL='C', ARCH='arm64',
                   STAGING_DIR=str(tc.parent), CROSS_COMPILE=str(tc / 'bin/aarch64-openwrt-linux-musl-'),
                   KBUILD_BUILD_TIMESTAMP='2026-12-02 00:00:00 UTC', KBUILD_BUILD_USER='openwrt',
                   KBUILD_BUILD_HOST='w1700k', KBUILD_BUILD_VERSION='1')
        argv = [str(ROOT / link.BWRAP), '--unshare-all', '--die-with-parent', '--ro-bind', '/', '/',
                '--bind', str(obj), str(obj), '--tmpfs', '/tmp', '--proc', '/proc', '--dev', '/dev',
                '/usr/bin/make', '-C', str(trees['kernel']), 'O=' + str(obj), '-j1']
        scripts = {p.name: digest(p) for p in (Path(__file__), HERE / 'refresh_inputs.py')}
        inputs = dict(source_lock_sha256=digest(LOCK), sync_evidence_sha256=EVIDENCE, scripts=scripts,
                      config_seed_sha256=digest(seed), config_sha256=evidence['target_objects']['config_sha256'],
                      paths={k:str(v) for k,v in trees.items()}, source_trees=before, env=env, argv=argv,
                      invocation=os.environ.get('INVOCATION_ID'), clean_output=True)
        save(run / 'inputs.json', inputs)
        pin = digest(run / 'inputs.json')
        print('Sealed fresh kernel inputs:', pin, flush=True)
        with (run / 'build.log').open('xb') as log:
            for goals in (['olddefconfig'], ['vmlinux', 'modules']):
                subprocess.run(argv + goals, env=env, stdin=subprocess.DEVNULL, stdout=log,
                               stderr=subprocess.STDOUT, check=True, timeout=10800)
                require(digest(obj / '.config') == inputs['config_sha256'], 'Kernel config drift')
        require(all(inventory(tree) == expected[tag] for tag, tree in trees.items()) and
                digest(LOCK) == inputs['source_lock_sha256'] and digest(run / 'inputs.json') == pin and
                all(digest(HERE / f) == sha for f,sha in scripts.items()), 'Build input changed')
        paths = ['vmlinux', 'Module.symvers', 'modules.order', *(str(wifi.DRIVER / n) for n in
                 ('airoha_npu.ko', 'airoha-eth.ko'))]
        hashes = {n: digest(path_under(obj, n)) for n in paths}
        table = wifi.symvers([obj / 'Module.symvers'])
        require((obj / 'include/config/kernel.release').read_text().strip() == lock['kernel'] and
                all(table.get(e) == 'airoha_npu' for e in link.NEW_EDGES), 'Fresh release/export mismatch')
        for n in paths[-2:]:
            mod = wifi.module(obj / n)
            require(mod['vermagic'].split()[0] == lock['kernel'] and not (set(mod['imports']) - table.keys()),
                    'Unresolved in-tree module: ' + n)
        save(run / 'kernel-result.json', dict(inputs_sha256=pin, outputs=hashes, export_names=len(table),
             source_rechecked=True, world=False, hardware=False))
        print('Fresh kernel result:', digest(run / 'kernel-result.json'), flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('name')
    build(p.parse_args().name)

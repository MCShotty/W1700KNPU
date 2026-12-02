"""Recompile the single provider delta in a private overlay of the verified December kernel."""
import argparse
from contextlib import ExitStack
from copy import deepcopy
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / '2026-12-02-npu-module-build'))
import wireless_build as wifi
from kernel_build import ROOT, digest, inventory, link, path_under, replay, require, save

BASE_COMMIT = 'fc1235edb09175cfd445e30b65d5f45bdbce46cd'
INPUTS = 'ca438d4731b64b24e15f0f754f2f934477789a27dc0777352e2063fe687ea447'
PATCH = 'target/linux/airoha/patches-6.18/9999-w1700k-rx-event-admission.patch'
PATCH_SHA = '7ba9e7bd5abe193eb7285c91936e29c146480988201fdb92ed3c634c8c3f535c'
SOURCE = wifi.DRIVER / 'airoha_npu.c'
OBJECT = wifi.DRIVER / 'w1700k/provider-main.o'
MODULE = wifi.DRIVER / 'airoha_npu.ko'
PRE = 'cb727d582c3c420850fbb3140d522656c57b64dedc2f9ba58729cadf6accc10e'
POST = '44a71bbe0bbcc6cd5fbb2c412ef746f53a5475a95b8ab789060045ec425b6f66'


def delta(old, new):
    expected = deepcopy(old)
    expected['snapshot'] = 'ubi2-20261202-checked-npu-rxq'
    expected['build_directory'] = '.build/openwrt-ubi2-20261202-rxq'
    rows = expected['openwrt']['changed_files']
    require(PATCH not in {r['path'] for r in rows}, 'Patch already in the parent')
    rows.append(dict(path=PATCH, mode='0o644', sha256=PATCH_SHA))
    rows.sort(key=lambda r: r['path'])
    require(expected == new, 'Source lock differs beyond the one provider delta')


def unchanged(obj):
    return {str(p): digest(path_under(obj, p)) for p in
            ('Module.symvers', 'modules.order', 'vmlinux', '.config', wifi.DRIVER / 'airoha-eth.ko')}


def inside(record):
    require(record.name == 'request.json' and record.parent.parent == link.SCRATCH and
            path_under(link.SCRATCH, record) == record, 'Unexpected internal rebuild request')
    req = json.loads(record.read_bytes())
    out, kernel = Path(req['obj']), Path(req['kernel'])
    work = record.parent / 'work'
    typ = subprocess.check_output(['findmnt', '-n', '-o', 'FSTYPE', '--mountpoint', out], text=True).strip()
    require(out == link.SCRATCH / 'december-kernel-a/kbuild' and typ == 'overlay' and
            os.statvfs(ROOT).f_flag & os.ST_RDONLY and os.statvfs(kernel).f_flag & os.ST_RDONLY and
            os.readlink('/proc/self/ns/net') != req['host_netns'], 'Expected a private offline kernel overlay')
    require(digest(path_under(kernel, SOURCE)) == POST and digest(path_under(out, OBJECT)) == req['old_object'],
            'Unexpected source or old object in the overlay')
    # Only remove the old TU in the writable overlay; the underlying build is read-only.
    path_under(out, OBJECT).unlink()
    subprocess.run(['/usr/bin/make', '-C', kernel, 'O=' + str(out), '-j1', 'modules'],
                   env=req['environment'], check=True, timeout=5400)
    require(unchanged(out) == req['unchanged'], 'Kernel, export table, module order, config or Ethernet drift')
    require(digest(path_under(out, OBJECT)) != req['old_object'] and
            digest(path_under(out, MODULE)) != req['old_module'], 'Provider was not rebuilt')
    for name in (OBJECT, MODULE):
        shutil.copyfile(path_under(out, name), work / name.name)


def run(args):
    with ExitStack() as held:
        replay.acquire_writers(held)
        replay.scratch_mount()
        budget = link.admission(link.SCRATCH)
        obj, inputs, baseline = wifi.parent('december-kernel-a', args.kernel_receipt, INPUTS, BASE_COMMIT)
        lock = path_under(ROOT, 'firmware/source-lock.json')
        active_pin = digest(lock)
        delta(baseline, json.loads(lock.read_bytes()))
        patch = path_under(ROOT / 'firmware/overlay/openwrt', PATCH)
        kernel = path_under(ROOT, inputs['paths']['kernel'], directory=True)
        require(digest(patch) == PATCH_SHA and digest(path_under(kernel, SOURCE)) == PRE, 'Wrong patch or preimage')
        headers = wifi.abi_inputs(obj, inputs)
        toolchain = path_under(ROOT, inputs['paths']['toolchain'], directory=True)
        require(inventory(toolchain) == inputs['source_trees']['toolchain'], 'Toolchain changed')
        dest = link.output_name(link.SCRATCH, args.name)
        dest.mkdir()
        save(dest / 'admission.json', budget)
        work = dest / 'work'
        work.mkdir()
        src = work / 'amended'
        post = src / SOURCE
        post.parent.mkdir(parents=True)
        shutil.copyfile(kernel / SOURCE, post)
        applied = subprocess.check_output(['patch', '--batch', '--fuzz=0', '-p1', '-d', src, '-i', patch], text=True)
        require(digest(post) == POST and 'offset' not in applied and 'fuzz' not in applied, 'Provider patch drift')
        upper, overlay_work = work / 'upper', work / 'overlay-work'
        upper.mkdir()
        overlay_work.mkdir()
        base_artifacts = unchanged(obj)
        req = dict(source_lock_sha256=active_pin, base_lock_sha256=inputs['source_lock_sha256'],
                   kernel_receipt_sha256=args.kernel_receipt, inputs_sha256=INPUTS,
                   obj=str(obj), kernel=str(kernel), old_object=digest(obj / OBJECT), old_module=digest(obj / MODULE),
                   unchanged=base_artifacts, host_netns=os.readlink('/proc/self/ns/net'), environment=inputs['env'])
        record = dest / 'request.json'
        save(record, req)
        with (dest / 'build.log').open('xb') as log:
            subprocess.run([ROOT / link.BWRAP, '--unshare-all', '--die-with-parent', '--ro-bind', '/', '/',
                            '--bind', work, work, '--ro-bind', post, kernel / SOURCE, '--overlay-src', obj,
                            '--overlay', upper, overlay_work, obj, '--tmpfs', '/tmp', '--proc', '/proc', '--dev', '/dev',
                            '/usr/bin/python3', '-B', Path(__file__).resolve(), '--inside', record],
                           stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=5500)
        require(digest(obj / OBJECT) == req['old_object'] and digest(obj / MODULE) == req['old_module'] and
                unchanged(obj) == base_artifacts and wifi.abi_inputs(obj, inputs) == headers and
                digest(lock) == active_pin and digest(patch) == PATCH_SHA, 'A bound input changed')
        new = wifi.module(work / MODULE.name)
        old = wifi.module(obj / MODULE)
        table = wifi.symvers([obj / 'Module.symvers'])
        require(new['vermagic'] == old['vermagic'] and new['exports'] == old['exports'] and
                set(new['imports']) <= table.keys() and link.NEW_EDGES <= set(new['exports']), 'Provider ABI differs')
        save(dest / 'provider-result.json', dict(request_sha256=digest(record), source_lock_sha256=active_pin,
             patch_sha256=PATCH_SHA, postimage_sha256=POST, object_sha256=digest(work / OBJECT.name),
             module=new, parent_kernel_receipt_sha256=args.kernel_receipt, kernel_build_inputs=headers,
             export_table_sha256=base_artifacts['Module.symvers'], originals_rechecked=True,
             world=False, hardware=False))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel-receipt')
    parser.add_argument('--name')
    parser.add_argument('--inside', type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.inside:
        inside(args.inside)
    elif args.name and args.kernel_receipt:
        run(args)
    else:
        parser.error('Specify the pinned --kernel-receipt and a fresh --name')

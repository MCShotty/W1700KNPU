"""Build both real OpenWrt radio packages against the refreshed kernel and verify their kmods."""
import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

from refresh_inputs import HERE, LOCK, ROOT, configuration, digest, inventory, link, path_under, replay, require, save, storage, wifi
from kernel_build import capture
from npu_replay_proof import read_pinned
import npu_module_closure as closure

SCOPES = ('include', 'package/kernel/mac80211', 'package/kernel/mt76', 'package/kernel/linux',
          'target/linux/airoha/modules.mk', 'rules.mk', 'scripts/gen-dependencies.sh',
          'scripts/strip-kmod.sh', 'scripts/rstrip.sh')
ROOTS = ('airoha_npu', 'airoha-eth', 'compat', 'cfg80211', 'mac80211', 'mt76', 'mt76-connac-lib', 'mt7996e')


def package_inputs(build, lock, evidence):
    tree, = (r['tracked_patched_tree'] for r in evidence['source_export'] if r['component'] == 'openwrt')
    raw = subprocess.check_output(['git', '-C', build, 'ls-tree', '-rz', tree, '--', *SCOPES])
    expected = {}
    for line in raw.rstrip(b'\0').split(b'\0'):
        fields, name = line.split(b'\t', 1)
        mode, typ, blob = fields.split()
        require(typ == b'blob' and mode in (b'100644', b'100755'), 'Unexpected package input type')
        expected[name.decode()] = ('git', blob.decode(), int(mode, 8) & 0o777)
    for row in lock['openwrt']['changed_files']:
        name = row['path']
        if any(name == s or name.startswith(s + '/') for s in SCOPES):
            expected[name] = ('sha256', row['sha256'], int(row['mode'], 8))
    actual = set()
    for scope in SCOPES:
        base = build / scope
        for path in base.rglob('*') if base.is_dir() else (base,):
            require(not path.is_symlink(), 'Unexpected symlink in package inputs: ' + str(path))
            if not path.is_dir():
                actual.add(path.relative_to(build).as_posix())
    require(actual == expected.keys(), 'Package recipe roster differs from the reviewed tree')
    fingerprint = hashlib.sha256()
    for name, (kind, pin, mode) in sorted(expected.items()):
        p = path_under(build, name)
        data = p.read_bytes()
        sha = hashlib.sha256(data).hexdigest()
        observed = sha if kind == 'sha256' else hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest()
        require(observed == pin and p.stat().st_mode & 0o777 == mode, 'Package input drift: ' + name)
        fingerprint.update((json.dumps([name, mode, sha]) + '\n').encode())
    return dict(tree=tree, files=len(expected), sha256=fingerprint.hexdigest())


def parent(args):
    evidence, lock, build, _, trees, expected = configuration()
    obj, inputs, parent_lock = wifi.parent(args.kernel, args.kernel_receipt, args.kernel_inputs)
    kr, _ = read_pinned(path_under(obj.parent,'kernel-result.json'),args.kernel_receipt)
    if 'recovery_sha256' in kr or 'recovery_name' in kr:
        import recover_link as recovery
        rep = path_under(link.SCRATCH,kr['recovery_name'],directory=True)
        record, _ = read_pinned(path_under(rep,'recovery.json'),kr['recovery_sha256'])
        require(record['kernel_inputs_sha256'] == args.kernel_inputs == recovery.PIN and
                record['old_complete_kernel_sha256'] == recovery.OLD_RESULT and
                record['original_invocation'] == inputs['invocation'] and record['invocation'] != inputs['invocation'] and
                record['tools'] == {n:digest(HERE/n) for n in ('recover_link.py','object_cache.py')} and
                digest(path_under(rep,'seed-files.json')) == record['seed_roster_sha256'] and
                digest(path_under(rep,'interrupted-kbuild.jsonl')) == record['interrupted']['sha256'] and
                record['eligible_counts']['target-object'] > 0 and (rep/'interrupted-kbuild').is_dir(),
                'Interrupted kernel provenance differs')
    require(parent_lock == lock and inputs.get('clean_output') is True and inputs['source_trees'] == expected and
            inputs['paths'] == {k:str(v) for k,v in trees.items()} and
            inputs['config_sha256'] == evidence['target_objects']['config_sha256'] and
            inputs['scripts'] == {n:digest(HERE / n) for n in ('refresh_inputs.py', 'build_kernel.py')},
            'Kernel receipt not bound to the reviewed fresh build')
    return evidence, lock, build, obj, inputs, trees


def commands(build, obj, tc, work):
    return [wifi.pkg_command(build, obj, tc, work, pkg, goal)
            for pkg, goal in (('mac80211', 'npu-backports'), ('mt76', 'npu-radio'))]


def tools_used():
    files = (Path(__file__), HERE / 'refresh_inputs.py', Path(closure.__file__),
             Path(wifi.__file__), wifi.HERE / 'wireless.mk')
    return {f.relative_to(ROOT).as_posix():digest(f) for f in files}


def products(obj, work, release):
    tables, paths = wifi.products(obj, work)
    linked = wifi.check_symbols(paths, tables, release)
    ethernet = link.inspect_linked(paths[1].read_bytes(), release, with_qdma=True)
    deps = closure.inspect(obj, work, ROOTS, release)
    require(all(deps['modules'][closure.modname(n)]['sha256'] == row['sha256'] for n,row in linked.items()),
            'Root module and closure disagree')
    return dict(linked=linked, ethernet=ethernet, dependency_closure=deps, table_sha256=[digest(p) for p in tables])


def build_radio(args):
    with ExitStack() as held:
        replay.acquire_writers(held)
        replay.scratch_mount()
        budget = link.admission(link.SCRATCH)
        free = shutil.disk_usage(link.SCRATCH)
        budget['output'] = storage.evaluate(dict(host=storage.windows_query('W1700K-BuildScratch-20261021'),
                                             guest=dict(free_bytes=free.free, total_bytes=free.total)),
                                             dict(snapshot=512 << 20, cache=0, overlay=0, output=3 << 30, margin=12 << 30))
        require(budget['output']['passed'], 'Insufficient space for clean wireless packages')
        evidence, lock, checkout, obj, inputs, trees = parent(args)
        kernel_abi = wifi.abi_inputs(obj, inputs)
        recipes, tc = package_inputs(checkout, lock, evidence), trees['toolchain']
        parser = wifi.parser_inputs(tc)
        scripts = tools_used()
        run = link.output_name(link.SCRATCH, args.name)
        run.mkdir()
        save(run / 'admission.json', budget)
        work = run / 'work'
        for n in ('stage', 'symvers'):
            (work / n).mkdir(parents=True)
        for tag in ('mt76', 'backports'):
            dest = work / tag
            shutil.copytree(trees[tag], dest, symlinks=True)
            require(capture(dest, run / (tag + '-inputs.jsonl')) == inputs['source_trees'][tag] and
                    not next(dest.rglob('*.ko'), None) and not (dest / 'Module.symvers').exists(),
                    'Unclean or mismatched wireless sources: ' + tag)
        require(inventory(tc) == inputs['source_trees']['toolchain'], 'Cross-toolchain drift')
        argv = commands(checkout, obj, tc, work)
        record = dict(source_lock_sha256=digest(LOCK), kernel_receipt_sha256=args.kernel_receipt,
                      kernel_inputs_sha256=args.kernel_inputs, kernel_build_inputs=kernel_abi, recipes=recipes,
                      host_parser=parser, scripts=scripts, commands=argv, source_records=inputs['source_trees'],
                      invocation=os.environ.get('INVOCATION_ID'))
        save(run / 'wireless-inputs.json', record)
        pin = digest(run / 'wireless-inputs.json')
        print('Sealed current wireless inputs:', pin, flush=True)
        env = dict(PATH=f'{tc}/bin:{tc.parent}/host/bin:/usr/local/bin:/usr/bin:/bin', HOME='/tmp', LC_ALL='C',
                   STAGING_DIR=str(work / 'stage'))
        sandbox = [str(ROOT / link.BWRAP), '--unshare-all', '--die-with-parent', '--ro-bind', '/', '/',
                   '--bind', str(work), str(work), '--tmpfs', '/tmp', '--proc', '/proc', '--dev', '/dev']
        for pkg, cmd in zip(('mac80211', 'mt76'), argv, strict=True):
            with (run / (pkg + '.log')).open('xb') as log:
                subprocess.run(sandbox + cmd, env=env, stdin=subprocess.DEVNULL, stdout=log,
                               stderr=subprocess.STDOUT, check=True, timeout=3600)
            if pkg == 'mac80211':
                shutil.copyfile(path_under(work, 'backports/Module.symvers'), work / 'symvers/mac80211.symvers')
        output = products(obj, work, lock['kernel'])
        wifi.parent(args.kernel, args.kernel_receipt, args.kernel_inputs)
        require(wifi.abi_inputs(obj, inputs) == kernel_abi and package_inputs(checkout, lock, evidence) == recipes and
                parser == wifi.parser_inputs(tc) and tools_used() == scripts and digest(LOCK) == record['source_lock_sha256']
                and digest(run / 'wireless-inputs.json') == pin, 'Inputs changed during wireless build')
        save(run / 'wireless-result.json', dict(wireless_inputs_sha256=pin, **output, apk=False, world=False, hardware=False))
        print('Current wireless result:', digest(run / 'wireless-result.json'), flush=True)


def verify(args):
    evidence, lock, checkout, obj, inputs, trees = parent(args)
    run = path_under(link.SCRATCH, args.name, directory=True)
    receipt, _ = read_pinned(path_under(run, 'wireless-result.json'), args.verify)
    record, _ = read_pinned(path_under(run, 'wireless-inputs.json'), receipt['wireless_inputs_sha256'])
    work = path_under(run, 'work', directory=True)
    require(record['source_lock_sha256'] == digest(LOCK) and record['kernel_receipt_sha256'] == args.kernel_receipt and
            record['kernel_inputs_sha256'] == args.kernel_inputs and record['source_records'] == inputs['source_trees']
            and record['scripts'] == tools_used() and record['recipes'] == package_inputs(checkout, lock, evidence)
            and record['kernel_build_inputs'] == wifi.abi_inputs(obj, inputs)
            and record['host_parser'] == wifi.parser_inputs(trees['toolchain']) and
            record['commands'] == commands(checkout, obj, trees['toolchain'], work), 'Wireless provenance mismatch')
    for tag in ('mt76', 'backports'):
        require(digest(path_under(run, tag + '-inputs.jsonl')) == record['source_records'][tag]['sha256'],
                'Wireless input table drift: ' + tag)
    actual = products(obj, work, lock['kernel'])
    require(receipt == dict(wireless_inputs_sha256=digest(run / 'wireless-inputs.json'),
                            **actual, apk=False, world=False, hardware=False), 'Linked output differs on readback')
    return actual


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('kernel', 'kernel-inputs', 'kernel-receipt', 'name'):
        parser.add_argument('--' + key, required=True)
    parser.add_argument('--verify', metavar='RESULT_SHA256')
    args = parser.parse_args()
    if args.verify:
        v = verify(args)
        print('Read back', len(v['linked']), 'roots and', len(v['dependency_closure']['modules']), 'total modules')
    else:
        build_radio(args)

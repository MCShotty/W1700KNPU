"""Link the December wireless stack against verified exports from its own kernel."""
import argparse
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

from kernel_build import ROOT, capture, digest, inventory, link, path_under, replay, require, save
from npu_replay_proof import read_pinned

sys.path.insert(0, str(ROOT / 'tests/npu'))
from test_current_provider_module import module

HERE = Path(__file__).resolve().parent
RADIOS = ('mt76.ko', 'mt76-connac-lib.ko', 'mt7996/mt7996e.ko')
BACKPORTS = ('compat/compat.ko', 'net/wireless/cfg80211.ko', 'net/mac80211/mac80211.ko')
DRIVER = Path('drivers/net/ethernet/airoha')


def symvers(paths):
    symbols = {}
    for path in paths:
        for row in path.read_text().splitlines():
            crc, name, owner, export, *_ = row.split()
            require(re.fullmatch(r'0x[0-9a-fA-F]{8}', crc) and export.startswith('EXPORT_SYMBOL')
                    and name not in symbols, f'Invalid or duplicate export: {name}')
            symbols[name] = Path(owner).name
    return symbols


def check_symbols(paths, tables, release):
    exports = symvers(tables)
    selected = {p.stem: module(p) for p in paths}
    wanted = {'airoha_npu', 'airoha-eth', *(Path(n).stem for n in (*BACKPORTS, *RADIOS))}
    require(len(paths) == len(wanted) and set(selected) == wanted, 'Incomplete or duplicate module roster')
    magic = {row['vermagic'] for row in selected.values()}
    require(len(magic) == 1 and next(iter(magic)).split()[0] == release, 'Module vermagic mismatch')
    for name, row in selected.items():
        missing = set(row['imports']) - exports.keys()
        require(not missing, f'{name}: imports absent from matched exports: {sorted(missing)}')
        require(all(exports.get(symbol) == name for symbol in row['exports']),
                f'{name}: binary exports disagree with the symbol table owner')
    for edge in link.NEW_EDGES:
        require(edge in selected['mt76']['imports'] and edge in selected['airoha_npu']['exports'] and
                exports.get(edge) == 'airoha_npu', 'Unresolved queue ownership edge: ' + edge)
    return selected


def pkg_command(build, obj, toolchain, work, pkg, goal):
    prefix = str(toolchain / 'bin/aarch64-openwrt-linux-musl-')
    host = toolchain.parent / 'host'
    src = work / ('backports' if pkg == 'mac80211' else 'mt76')
    return ['/usr/bin/make', '-r', '-j1', '--no-print-directory', '-C', str(build / 'package/kernel' / pkg),
            '-f', 'Makefile', '-f', str(HERE / 'wireless.mk'), 'TOPDIR=' + str(build),
            'BUILD_VARIANT=' + ('regular' if pkg == 'mac80211' else ''), 'PKG_JOBS=-j1',
            'PKG_BUILD_DIR=' + str(src), 'LINUX_DIR=' + str(obj),
            'NPU_KERNEL_SOURCE=' + str((obj / 'source').resolve(strict=True)),
            'TARGET_CC=' + prefix + 'gcc', 'KERNEL_CC=' + prefix + 'gcc', 'KERNEL_CROSS=' + prefix,
            'TOOLCHAIN_DIR=' + str(toolchain), 'STAGING_DIR=' + str(work / 'stage'),
            'STAGING_DIR_HOST=' + str(host), 'DL_VERIFIED_DIR=/tmp/owrt-dl-verified',
            'LEX=' + str(host / 'bin/flex'), 'YACC=' + str(host / 'bin/bison') + ' -y',
            'M4=' + str(host / 'bin/m4'), 'BISON_PKGDATADIR=' + str(host / 'share/bison'),
            'PKG_SYMVERS_DIR=' + str(work / 'symvers'), goal]


def parser_inputs(toolchain):
    host = path_under(toolchain.parent, 'host', directory=True)
    return dict(binaries={n: digest(path_under(host / 'bin', n)) for n in ('flex', 'bison', 'm4', 'mkhash')},
                bison_data=inventory(path_under(host, 'share/bison', directory=True)))


def bound_lock(pin, commit=None):
    if commit is None:
        raw = (ROOT / 'firmware/source-lock.json').read_bytes()
    else:
        require(re.fullmatch(r'[0-9a-f]{40}', commit), 'Use an immutable project commit')
        raw = subprocess.check_output(['git', '-C', ROOT, 'show', commit + ':firmware/source-lock.json'])
    require(hashlib.sha256(raw).hexdigest() == pin, 'Kernel does not match the selected source lock')
    return json.loads(raw)


def parent(name, pin, input_pin, source_commit=None):
    require(re.fullmatch(r'[a-z][a-z0-9-]{0,39}', name), 'Invalid kernel build name')
    folder = path_under(link.SCRATCH, name, directory=True)
    receipt, _ = read_pinned(path_under(folder, 'kernel-result.json'), pin)
    require(receipt['inputs_sha256'] == input_pin, 'Kernel result refers to another input inventory')
    inputs, _ = read_pinned(path_under(folder, 'inputs.json'), input_pin)
    require(receipt['source_rechecked'] is True, 'Kernel inputs were not rechecked')
    lock = bound_lock(inputs['source_lock_sha256'], source_commit)
    obj = path_under(folder, 'kbuild', directory=True)
    expected = {'vmlinux', 'Module.symvers', 'modules.order', *(str(DRIVER / f) for f in ('airoha_npu.ko', 'airoha-eth.ko'))}
    require(set(receipt['outputs']) == expected and digest(path_under(obj, '.config')) == inputs['config_sha256']
            and all(digest(path_under(obj, n)) == h for n, h in receipt['outputs'].items()),
            'Kernel evidence or actual linked files differ')
    return obj, inputs, lock


def abi_inputs(obj, inputs):
    source = path_under(ROOT, inputs['paths']['kernel'], directory=True)
    require((obj / 'source').resolve(strict=True) == source and
            inventory(source) == inputs['source_trees']['kernel'], 'Kernel source/header tree differs')
    return dict(trees={n: inventory(path_under(obj, n, directory=True))
                       for n in ('include', 'arch/arm64/include/generated')},
                files={n: digest(path_under(obj, n)) for n in ('Makefile', 'scripts/basic/fixdep',
                       'scripts/mod/modpost', 'scripts/module.lds')})


def products(obj, work):
    tables = [obj / 'Module.symvers', work / 'symvers/mac80211.symvers', work / 'mt76/Module.symvers']
    paths = [obj / DRIVER / 'airoha_npu.ko', obj / DRIVER / 'airoha-eth.ko',
             *(path_under(work / 'backports', n) for n in BACKPORTS),
             *(path_under(work / 'mt76', n) for n in RADIOS)]
    require(digest(path_under(work / 'backports', 'Module.symvers')) == digest(tables[1]),
            'Staged and generated backports exports differ')
    return tables, paths


def verify(args):
    obj, inputs, lock = parent(args.kernel, args.kernel_receipt, args.kernel_inputs, args.source_commit)
    require(re.fullmatch(r'[a-z][a-z0-9-]{0,39}', args.name), 'Invalid wireless build name')
    run = path_under(link.SCRATCH, args.name, directory=True)
    receipt, pin = read_pinned(path_under(run, 'wireless-result.json'), args.verify)
    require(receipt.get('source_commit') == args.source_commit and
            receipt['kernel_receipt_sha256'] == args.kernel_receipt and
            receipt['source_lock_sha256'] == inputs['source_lock_sha256'], 'Result bound to another kernel')
    for name in ('backports', 'mt76'):
        entry = inputs['source_trees'][name]
        require(receipt['source_records'][name] == entry and
                digest(path_under(run, name + '-inputs.jsonl')) == entry['sha256'],
                'Wireless source inventory differs: ' + name)
    require(receipt['source_files'] == {p.name: digest(p) for p in (Path(__file__), HERE / 'wireless.mk')},
            'Wireless link recipe differs')
    require(receipt['host_parser'] == parser_inputs(Path(inputs['paths']['toolchain'])), 'Host parser tools differ')
    work = path_under(run, 'work', directory=True)
    tables, paths = products(obj, work)
    require(receipt['kernel_build_inputs'] == abi_inputs(obj, inputs) and
            receipt['table_sha256'] == [digest(p) for p in tables] and
            receipt['linked'] == check_symbols(paths, tables, lock['kernel']), 'Linked module readback differs')
    link.inspect_linked(paths[1].read_bytes(), lock['kernel'], with_qdma=True)
    print(f'Verified {len(paths)} linked modules, receipt {pin}. No image or hardware test.')


def build(args):
    with ExitStack() as held:
        replay.acquire_writers(held)
        replay.scratch_mount()
        budget = link.admission(link.SCRATCH)
        free = shutil.disk_usage(link.SCRATCH)
        budget['wireless_output'] = link.storage.evaluate(
            dict(host=link.storage.windows_query('W1700K-BuildScratch-20261021'),
                 guest=dict(free_bytes=free.free, total_bytes=free.total)),
            dict(snapshot=512 << 20, cache=0, overlay=0, output=3 << 30, margin=12 << 30))
        require(budget['wireless_output']['passed'], 'Insufficient wireless build reserve')
        obj, inputs, lock = parent(args.kernel, args.kernel_receipt, args.kernel_inputs, args.source_commit)
        headers = abi_inputs(obj, inputs)
        openwrt = path_under(ROOT, lock['build_directory'], directory=True)
        run = link.output_name(link.SCRATCH, args.name)
        run.mkdir()
        save(run / 'admission.json', budget)
        work = run / 'work'
        work.mkdir()
        (work / 'symvers').mkdir()
        staged = work / 'stage'
        staged.mkdir()
        toolchain = path_under(ROOT, inputs['paths']['toolchain'], directory=True)
        parser_tools = parser_inputs(toolchain)
        records = {}
        for name in ('mt76', 'backports'):
            source = path_under(openwrt, inputs['paths'][name], directory=True)
            dest = work / name
            shutil.copytree(source, dest, symlinks=True)
            records[name] = capture(dest, run / (name + '-inputs.jsonl'))
            require(records[name] == inputs['source_trees'][name] and not list(dest.rglob('*.ko')) and
                    not (dest / 'Module.symvers').exists(), 'Wireless source or fresh-output check failed: ' + name)
        require(inventory(toolchain) == inputs['source_trees']['toolchain'], 'Cross-toolchain changed')
        env = dict(PATH=f'{toolchain}/bin:{toolchain.parent}/host/bin:/usr/local/bin:/usr/bin:/bin', HOME='/tmp', LC_ALL='C',
                   STAGING_DIR=str(staged))
        sandbox = [str(ROOT / link.BWRAP), '--unshare-all', '--die-with-parent', '--ro-bind', '/', '/',
                   '--bind', str(work), str(work), '--tmpfs', '/tmp', '--proc', '/proc', '--dev', '/dev']
        commands = []
        for pkg, goal in (('mac80211', 'npu-backports'), ('mt76', 'npu-radio')):
            argv = pkg_command(openwrt, obj, toolchain, work, pkg, goal)
            commands.append(argv)
            with (run / (pkg + '.log')).open('xb') as log:
                subprocess.run(sandbox + argv, env=env, stdin=subprocess.DEVNULL, stdout=log,
                               stderr=subprocess.STDOUT, check=True, timeout=3600)
            if pkg == 'mac80211':
                shutil.copyfile(path_under(work / 'backports', 'Module.symvers'), work / 'symvers/mac80211.symvers')
        tables, paths = products(obj, work)
        selected = check_symbols(paths, tables, lock['kernel'])
        link.inspect_linked(paths[1].read_bytes(), lock['kernel'], with_qdma=True)
        parent(args.kernel, args.kernel_receipt, args.kernel_inputs, args.source_commit)
        require(abi_inputs(obj, inputs) == headers and parser_inputs(toolchain) == parser_tools,
                'Generated Kbuild headers or host tools changed during linking')
        save(run / 'wireless-result.json', dict(kernel_receipt_sha256=args.kernel_receipt,
             kernel_build_inputs=headers, host_parser=parser_tools,
             source_lock_sha256=inputs['source_lock_sha256'], source_commit=args.source_commit,
             source_records=records, commands=commands,
             table_sha256=[digest(p) for p in tables], linked=selected,
             source_files={p.name: digest(p) for p in (Path(__file__), HERE / 'wireless.mk')},
             world=False, hardware=False))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel', required=True)
    parser.add_argument('--kernel-receipt', required=True)
    parser.add_argument('--kernel-inputs', required=True, help='Independent SHA-256 of the admitted input record')
    parser.add_argument('--source-commit', help='Read the admitted lock from this exact project commit instead of the working tree')
    parser.add_argument('--name', required=True)
    parser.add_argument('--verify', metavar='WIRELESS_RECEIPT_SHA256', help='Independently re-read linked outputs')
    options = parser.parse_args()
    try:
        (verify if options.verify else build)(options)
    except (OSError, ValueError, AssertionError, subprocess.SubprocessError) as exc:
        parser.exit(1, f'December wireless link: {exc}\n')

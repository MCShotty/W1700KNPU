"""Package verified linked modules through OpenWrt and check the bytes extracted from each APK."""
import argparse
from graphlib import TopologicalSorter
import json
from pathlib import Path
import re
import shutil
import subprocess
from tempfile import TemporaryDirectory

import apk_stage as apk
import build_radio as radio
import npu_module_closure as modules
import package_abi
from refresh_inputs import HERE, LOCK, ROOT, digest, link, path_under, require, save, wifi
from npu_replay_proof import read_pinned
from verify_merged_image import KMOD_OBJCOPY_ARGS

PKG_ROOTS = ('kmod-mt7996e', 'kmod-mt7996-firmware', 'kmod-airoha-eth')
GROUPS = ('linux', 'mt76', 'mac80211')
FW_MACROS = ('MT7996_FIRMWARE_WM', 'MT7996_FIRMWARE_WA', 'MT7996_FIRMWARE_DSP', 'MT7996_ROM_PATCH',
             'MT7996_EEPROM_DEFAULT', 'MT7996_EEPROM_DEFAULT_INT')


def radio_firmware(source, table, pin):
    require(digest(table) == pin, 'Unbound radio source inventory')
    with table.open('rb') as f:
        files = dict(json.loads(line) for line in f)

    def reviewed(name):
        row = files.get(name, {})
        p = path_under(source, name)
        require(row.get('kind') == 'file' and row.get('sha256') == digest(p) and
                row['mode'] == p.stat().st_mode & 0o777, 'Radio firmware input drift: ' + name)
        return p

    header = reviewed('mt7996/mt7996.h').read_text()
    found = {}
    for macro in FW_MACROS:
        hits = re.findall(r'^#define\s+' + macro + r'\s+"mediatek/mt7996/(mt7996_[a-z0-9_]+\.bin)"$', header, re.M)
        require(len(hits) == 1 and hits[0] not in found, 'Missing or ambiguous selected firmware macro: ' + macro)
        found[hits[0]] = reviewed('firmware/mt7996/' + hits[0])
    return found


def dependencies(native, release, abi):
    deps = []
    for spec in native.split(', '):
        if spec.startswith('kernel '):
            require(spec == f'kernel (={release}~{abi}-r1)', 'Missing or foreign native kernel package ABI')
            deps.append(f'kernel={release}~{abi}-r1')
        else:
            require(re.fullmatch(r'[a-z0-9][a-z0-9.+_-]*', spec), 'Unsupported dependency in selected package: ' + spec)
            deps.append(spec)
    require(deps.count(f'kernel={release}~{abi}-r1') == 1 and len(set(deps)) == len(deps),
            'Invalid native dependency record')
    return deps


def package_plan(catalog, selected, release, abi):
    todo, graph, external, native = list(PKG_ROOTS), {}, set(), {}
    while todo:
        p = todo.pop()
        if p in graph:
            continue
        require(p in selected and p in catalog, 'Missing selected native package: ' + p)
        ds = dependencies(catalog[p]['declared'], release, abi)
        kmods = [n for n in ds if n.startswith('kmod-')]
        external.update(n for n in ds if not n.startswith(('kmod-', 'kernel=')))
        graph[p] = kmods
        native[p] = ds
        todo.extend(kmods)
    require(external <= selected, 'Unselected runtime packages: ' + str(sorted(external - selected)))
    return list(TopologicalSorter(graph).static_order()), native, sorted(external)


def install_set(work, build, obj, linked_work, release, abi_file, stamps, closure, mt76_inventory):
    tc, host = apk.tools_for_build()
    abi = abi_file.read_text().strip()
    require(re.fullmatch('[0-9a-f]{32}', abi), 'No verified package ABI')
    order_index = modules.module_index([('kernel', obj), ('backports', linked_work / 'backports'),
                                        ('mt76', linked_work / 'mt76')])
    config = set((build / '.config').read_text().splitlines())
    require('CONFIG_KERNEL_KALLSYMS=y' in config and
            not {'CONFIG_NO_STRIP=y','CONFIG_KERNEL_PROFILING=y'} & config, 'Unsupported strip profile')
    selected = {l.removeprefix('CONFIG_PACKAGE_')[:-2] for l in config if l.startswith('CONFIG_PACKAGE_') and l.endswith('=y')}
    require('CONFIG_TARGET_airoha_an7581_DEVICE_gemtek_w1700k-ubi=y' in config and
            'kmod-mt7996-firmware' in selected and 'kmod-mt7996-233-firmware' not in selected,
            'Unsupported board or radio firmware variant')
    fw = radio_firmware(linked_work / 'mt76', path_under(linked_work.parent, 'mt76-inputs.jsonl'), mt76_inventory)
    catalog, commands = {}, {}
    for group in GROUPS:
        src = work / group
        src.mkdir()
        if group != 'linux':
            area = 'mt76' if group == 'mt76' else 'backports'
            for tag, base, rel in order_index.values():
                if tag == area:
                    out = src / rel
                    out.parent.mkdir(exist_ok=True, parents=True)
                    origin = path_under(base, rel)
                    shutil.copyfile(origin, out)
                    out.chmod(0o644)
                    require(digest(out) == digest(origin), 'Private packaging input differs')
            if group == 'mt76':
                target = src / 'firmware/mt7996'
                target.mkdir(parents=True)
                for n, source in fw.items():
                    shutil.copyfile(source, target / n)
                    (target / n).chmod(0o644)
        commands[group] = apk.make_args(build, work, 'package/kernel/' + group, src, stamps[group],
                ['LINUX_DIR=' + str(obj), 'BUILD_VARIANT=' + ('regular' if group == 'mac80211' else '')])
        lines = apk.run_make(build, work, commands[group] + ['npu-package-list'], 'list-' + group,
                             kernel_abi=(obj,abi_file)).splitlines()
        for line in lines:
            if line.startswith('npu-package|'):
                _, name, archive, _, deps = line.split('|',4)
                if name.startswith('kmod-'):
                    require(name not in catalog and Path(archive).is_relative_to(work / 'out'),
                            'Duplicate package or unbound archive target')
                    catalog[name] = dict(group=group, archive=archive, declared=deps)
    order, native, other = package_plan(catalog, selected, release, abi)
    results, provided, firmware_files = {}, {}, {}
    objcopy = path_under(tc, 'bin/aarch64-openwrt-linux-musl-objcopy')
    for name in order:
        spec = catalog[name]
        args = commands[spec['group']] + ['NPU_PACKAGE=' + name, 'npu-package-archive']
        apk.run_make(build, work, args, 'pack-' + name, kernel_abi=(obj,abi_file))
        archive = path_under(work / 'out', Path(spec['archive']))
        meta = apk.apk_metadata(archive)['info']
        require(meta['name'] == name and meta['arch'] == 'aarch64_cortex-a53' and
                set(meta['depends']) == set(native[name]), 'Packaged dependency or architecture mismatch: ' + name)
        dest = work / ('extract-' + name)
        apk.extract(build, work, archive, dest)
        names = []
        for f in (dest / 'lib/firmware').rglob('*'):
            if f.is_dir():
                continue
            rel = f.relative_to(dest).as_posix()
            require(rel == 'lib/firmware/mediatek/mt7996/' + f.name and f.name in fw and
                    f.name not in firmware_files and f.resolve(strict=True) == f and digest(f) == digest(fw[f.name]),
                    'Radio firmware does not match its selected upstream input: ' + rel)
            firmware_files[f.name] = dict(package=name, path=rel, sha256=digest(f))
        for f in sorted(dest.rglob('*.ko')):
            rel = f.relative_to(dest)
            require(rel.parent == Path('lib/modules') / release and f.resolve(strict=True) == f,
                    'Foreign or aliased packaged kmod: ' + str(rel))
            mod = modules.modname(f.stem)
            require(mod in order_index and mod not in provided, 'Duplicate or unexpected packaged module: ' + mod)
            _, root, raw_rel = order_index[mod]
            original = path_under(root, raw_rel)
            raw_pin, packed_pin = digest(original), digest(f)
            with TemporaryDirectory(dir=work) as tmp:
                normalized = Path(tmp) / f.name
                subprocess.run([objcopy, *KMOD_OBJCOPY_ARGS, original, normalized], check=True, timeout=45,
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                require(digest(normalized) == packed_pin and digest(original) == raw_pin,
                        'Normalized raw bytes differ from extracted APK: ' + f.name)
            provided[mod] = dict(package=name, path=rel.as_posix(), linked_sha256=raw_pin, packaged_sha256=packed_pin)
            names.append(mod)
        results[name] = dict(archive=archive.relative_to(work).as_posix(), sha256=digest(archive),
                             bytes=archive.stat().st_size, version=meta['version'], modules=names,
                             depends=sorted(meta['depends']))
    require(set(firmware_files) == set(fw) and set(closure['modules']) <= provided.keys() and
            all(provided[n]['linked_sha256'] == row['sha256'] for n,row in closure['modules'].items()),
            'The APKs do not contain the full verified module dependency closure')
    return dict(packages=results, modules=provided, radio_firmware=firmware_files, required_kmods=order, external_packages=other,
                kernel_release=release, package_kernel_abi=abi, cross_objcopy_sha256=digest(objcopy),
                apk_tool_sha256=digest(path_under(host,'bin/apk')), external_userspace_checked_in_config_only=True)


def run(args):
    actual = radio.verify(args)
    evidence, lock, build, obj, inputs, _ = radio.parent(args)
    rdir = path_under(link.SCRATCH, args.name, directory=True)
    wdir = path_under(rdir, 'work', directory=True)
    abi = package_abi.verify(args.abi_name, args.abi_receipt)
    root = ROOT / '.local/npu-current-package-stage'
    af = path_under(root, Path(args.abi_name)/'kernel-meta/.vermagic')
    require(af.read_text().strip() == abi, 'Native ABI changed')
    work = apk.new_work(root,args.output)
    fdir = path_under(root, args.firmware_name, directory=True)
    fresult, _ = read_pinned(path_under(fdir, 'result.json'), args.firmware_receipt)
    archive = path_under(fdir, fresult['archive'])
    require(fresult['source_lock_sha256'] == digest(LOCK) and fresult['apk_sha256'] == digest(archive) and
            fresult['manifest_sha256'] == evidence['firmware_install']['manifest_sha256'] and
            fresult['rejected_missing_data_archive'] is True, 'Mismatched checked NPU firmware archive')
    apk.verify_firmware_archive(build, work, archive, evidence['firmware_install']['installed'], work/'npu-firmware')
    kr = path_under(link.SCRATCH, Path(args.kernel)/'kernel-result.json')
    rr = path_under(rdir,'wireless-result.json')
    output = install_set(work, build, obj, wdir, lock['kernel'], af, dict(linux=kr,mt76=rr,mac80211=rr),
                         actual['dependency_closure'], inputs['source_trees']['mt76']['sha256'])
    require(digest(kr) == args.kernel_receipt and digest(rr) == args.verify, 'External compile receipt changed')
    save(work/'result.json', dict(source_lock_sha256=digest(LOCK), kernel_receipt_sha256=args.kernel_receipt,
         wireless_receipt_sha256=args.verify, abi_receipt_sha256=args.abi_receipt,
         firmware_receipt_sha256=args.firmware_receipt, firmware_apk_sha256=digest(archive), **output,
         signed=False, installed=False, world=False, hardware=False))
    print('Verified native archives:',len(output['packages']), 'packaged kmods:',len(output['modules']),
          'receipt:',digest(work/'result.json'))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    for key in ('kernel','kernel-inputs','kernel-receipt','name','verify','abi-name','abi-receipt',
                'firmware-name','firmware-receipt','output'):
        p.add_argument('--'+key, required=True)
    run(p.parse_args())

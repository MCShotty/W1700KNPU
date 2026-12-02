"""Re-extract the APKs, resolve the packaged radio stack without loading it, and seal the offline producer."""
import argparse
from pathlib import Path
import shutil

import apk_stage as apk
import build_radio as radio
import kmod_packages as packages
import npu_module_closure as closure
import package_abi
from refresh_inputs import HERE, LOCK, ROOT, digest, link, path_under, require, save
from npu_replay_proof import read_pinned


def check_dry_order(lines, module_dir, module, graph):
    expected = set()
    def visit(n):
        if n not in expected:
            expected.add(n)
            for dep in graph[n]['depends']:
                visit(dep)
    visit(module)
    order = []
    for line in lines:
        fields = line.split()
        require(len(fields) == 2 and fields[0] == 'insmod', 'Unexpected command in resolver dry run')
        path = path_under(module_dir, Path(fields[1]))
        require(path.parent == module_dir and path.suffix == '.ko', 'Unexpected resolver module path')
        name = closure.modname(path.stem)
        require(name in expected and name not in order and set(graph[name]['depends']) <= set(order),
                'Incorrect resolver dependency order: ' + name)
        order.append(name)
    require(set(order) == expected and order[-1] == module, 'Inexact resolver dependency closure')
    return order


def resolve_packages(output, build, obj, pkgroot, doc, core, raw_work):
    release, abi = doc['kernel_release'], doc['package_kernel_abi']
    catalog = closure.module_index([('kernel',obj),('backports',raw_work/'backports'),('mt76',raw_work/'mt76')])
    merged = output/'loader-root'
    mods = merged/'lib/modules'/release
    mods.mkdir(parents=True)
    got, fw, graph, external = {}, {}, {}, set()
    all_deps = {}
    for name, row in doc['packages'].items():
        archive = path_under(pkgroot,row['archive'])
        require(digest(archive) == row['sha256'] and archive.stat().st_size == row['bytes'], 'Changed APK: ' + name)
        meta = apk.apk_metadata(archive)['info']
        ds = meta['depends']
        kdep = f'kernel={release}~{abi}-r1'
        require(meta['name'] == name and meta['arch'] == 'aarch64_cortex-a53' and meta['version'] == row['version']
                and sorted(ds) == row['depends'] and ds.count(kdep) == 1, 'APK identity or kernel ABI mismatch')
        all_deps[name] = {d for d in ds if d.startswith('kmod-')}
        external.update(d for d in ds if d != kdep and not d.startswith('kmod-'))
        dest = output/('verify-'+name)
        apk.extract(build,output,archive,dest)
        names = []
        for path in dest.rglob('*.ko'):
            n = closure.modname(path.stem)
            require(n in doc['modules'] and n in catalog and n not in got, 'Unaccounted kmod: ' + n)
            record = doc['modules'][n]
            relative = path.relative_to(dest)
            require(record['package'] == name and relative.as_posix() == record['path'] and
                    relative.parent == Path('lib/modules')/release and digest(path_under(dest,relative)) ==
                    record['packaged_sha256'], 'Packaged module differs: '+n)
            _, source, rpath = catalog[n]
            require(digest(path_under(source,rpath)) == record['linked_sha256'], 'Raw module changed: '+n)
            shutil.copyfile(path,mods/path.name)
            got[n] = record['packaged_sha256']
            names.append(n)
        require(sorted(names) == sorted(row['modules']), 'Incomplete archive roster for '+name)
        for p in (dest/'lib/firmware').rglob('*'):
            if p.is_dir():
                continue
            rel = p.relative_to(dest).as_posix()
            require(p.name not in fw and p.name in doc['radio_firmware'] and doc['radio_firmware'][p.name] ==
                    dict(path=rel, package=name, sha256=digest(path_under(dest,rel))), 'Unexpected radio firmware')
            fw[p.name] = digest(p)
    todo = list(packages.PKG_ROOTS)
    while todo:
        n = todo.pop()
        require(n in all_deps, 'Missing native kmod dependency: '+n)
        if n not in graph:
            graph[n] = sorted(all_deps[n])
            todo.extend(all_deps[n])
    require(graph.keys() == all_deps.keys() and got.keys() == doc['modules'].keys() and
            fw.keys() == doc['radio_firmware'].keys() and sorted(external) == doc['external_packages'],
            'Unexpected, missing, or unreachable package payload')
    for pkg, entry, value in [('airoha-npu','40-airoha-npu','airoha_npu'),('airoha-eth','41-airoha-eth','airoha-eth'),
                              ('mt7996e','mt7996e','mt7996e')]:
        etc = output / ('verify-kmod-'+pkg) / 'etc'
        require(path_under(etc,'modules.d/'+entry).read_text() == value+'\n', 'Autoload rule differs')
        if pkg != 'mt7996e':
            sym = etc/'modules-boot.d'/entry
            require(sym.is_symlink() and sym.readlink() == Path('../modules.d')/entry, 'Broken early module link')
    for f in ('modules.builtin','modules.builtin.modinfo','modules.order'):
        shutil.copyfile(path_under(obj,f),mods/f)
    depmod = apk.sandbox(build,merged,['/usr/sbin/depmod','-a','-b',merged,'-F',path_under(obj,'System.map'),release])
    require(depmod.returncode == 0 and not depmod.stdout.strip(), 'depmod diagnostic: '+depmod.stdout.decode()[-800:])
    orders = {}
    for root in ('airoha_npu','airoha_eth','mt7996e'):
        # --show-depends only prints actions; do not run the printed commands.
        probe = apk.sandbox(build,merged,['/usr/sbin/modprobe','--show-depends','--ignore-install',
                            '--config','/dev/null','--dirname',merged,'--set-version',release,root])
        require(probe.returncode == 0,'Host dry resolver failed: '+root)
        orders[root] = check_dry_order(probe.stdout.decode().splitlines(),mods,root,core['modules'])
    return dict(packages=len(graph), extracted_modules=len(got), radio_firmware=fw,
                external_packages=sorted(external), host_dry_run=orders, autoload_verified=True)


def run(args):
    import wifi_package
    actual = radio.verify(args)
    e, lock, build, obj, _, _ = radio.parent(args)
    root = ROOT/'.local/npu-current-package-stage'
    packs = path_under(root,args.packages,directory=True)
    doc, _ = read_pinned(path_under(packs,'result.json'),args.packages_pin)
    af = package_abi.verify(args.abi_name,args.abi_receipt)
    fdir = path_under(root,args.firmware_name,directory=True)
    frec, _ = read_pinned(path_under(fdir,'result.json'),args.firmware_receipt)
    fapk = path_under(fdir,frec['archive'])
    require(doc['source_lock_sha256'] == frec['source_lock_sha256'] == digest(LOCK) and
            doc['kernel_receipt_sha256'] == args.kernel_receipt and doc['wireless_receipt_sha256'] == args.verify and
            doc['abi_receipt_sha256'] == args.abi_receipt and doc['package_kernel_abi'] == af and
            doc['kernel_release'] == lock['kernel'] and doc['firmware_receipt_sha256'] == args.firmware_receipt and
            doc['firmware_apk_sha256'] == frec['apk_sha256'] == digest(fapk) and
            frec['manifest_sha256'] == e['firmware_install']['manifest_sha256'] and frec['rejected_missing_data_archive'],
            'Cannot combine these source, module and firmware producers')
    out = apk.new_work(root,args.output)
    _, fbytes = apk.verify_firmware_archive(build,out,fapk,e['firmware_install']['installed'],out/'checked-pair')
    wdir = path_under(link.SCRATCH,Path(args.name)/'work',directory=True)
    actual_pkgs = resolve_packages(out,build,obj,packs,doc,actual['dependency_closure'],wdir)
    wifi_userspace = wifi_package.verify(args.wifi_name,args.wifi_receipt,out)
    external = set(actual_pkgs['external_packages'])
    require({'wifi-scripts',apk.FIRMWARE} <= external,'Missing critical external package dependencies')
    save(out/'producer.json',dict(format='w1700k-december-module-producer-v1',source_lock_sha256=digest(LOCK),
         build_config_sha256=e['build_config_sha256'],kernel_release=lock['kernel'],package_kernel_abi=af,
         kernel_inputs_sha256=args.kernel_inputs,kernel_receipt_sha256=args.kernel_receipt,
         wireless_receipt_sha256=args.verify,packages_sha256=args.packages_pin,firmware_receipt_sha256=args.firmware_receipt,
         firmware_apk_sha256=digest(fapk),checked_pair=fbytes,abi_receipt_sha256=args.abi_receipt,
         closure=actual['dependency_closure'],package_readback=actual_pkgs,wifi_scripts=wifi_userspace,
         config_only_external_packages=sorted(external-{'wifi-scripts',apk.FIRMWARE}),
         paths=dict(kernel=args.kernel,wireless=args.name,packages=args.packages,firmware=args.firmware_name,abi=args.abi_name),
         full_rv32_replay=False,world=False,image=False,modules_loaded=False,hardware=False))
    print('Independent producer seal:',digest(out/'producer.json'))


if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('kernel','kernel-inputs','kernel-receipt','name','verify','abi-name','abi-receipt',
                'firmware-name','firmware-receipt','wifi-name','wifi-receipt','packages','packages-pin','output'):
        p.add_argument('--'+key,required=True)
    run(p.parse_args())

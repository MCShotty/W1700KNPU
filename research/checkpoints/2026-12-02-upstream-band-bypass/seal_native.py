"""Package verified current radio modules and read the actual APK dependency graph back."""
import argparse
from contextlib import ExitStack
from pathlib import Path

import link_radio as r
import apk_stage as apk
import kmod_packages as packages
import verify_deployment as deploy
import wifi_package as wifi
from link_radio import digest, get, path_under, read_pinned, require, save

NATIVE = '5a74d263eb96642288116c1579a6ac5cd11aaedf9d12338953621d6d5a02a237'
PARENT_WIFI = '1453bee906dea32bbf6c913a9a12cf749121f389b2a0da21d49d1bbed0b09ab7'


def only_apk(directory, pin):
    entries=list((directory/'out').rglob('*.apk'))
    require(len(entries)==1,'Expected a single input APK')
    archive=path_under(directory,entries[0])
    require(digest(archive)==pin,'Input APK changed')
    return archive


def wifi_readback(build, out, archive, checked):
    old=get(wifi.BASE,'sync-9fdf-wifi-acl-b')
    previous,_=read_pinned(old/'result.json',PARENT_WIFI)
    ref=path_under(old,previous['archive'])
    require(digest(ref)==previous['archive_sha256']==checked['archive_sha256'],'Changed Wi-Fi reference archive')
    roster={}
    for d in wifi.metadata(ref)['paths']:
        for f in d.get('files',[]):
            n=(Path(d.get('name',''))/f['name']).as_posix()
            if n!=wifi.LIST:
                require(n not in roster,'Repeated Wi-Fi payload')
                roster[n]=dict(sha256=f['hash'],mode=f['acl']['mode'],project_change=n in previous['payload']['project_paths'])
    checked_files=wifi.readback(build,out,archive,roster)
    require(checked_files==previous['payload'] and checked_files['files']==checked['files'],'Wi-Fi readback mismatch')
    return checked_files


def run(args):
    with ExitStack() as held:
        r.replay.acquire_writers(held);r.replay.scratch_mount()
        budget=r.link.admission(r.link.SCRATCH)
        native,_=read_pinned(r.HERE/'NATIVE-INPUTS.json',NATIVE)
        lock,_=read_pinned(r.ROOT/'firmware/source-lock.json',native['source_lock_sha256'])
        build=get(r.ROOT,lock['build_directory'])
        stage=get(r.link.SCRATCH,r.STAGE)
        radio_dir=get(r.link.SCRATCH,args.radio)
        radio,_=read_pinned(path_under(radio_dir,'wireless-result.json'),args.radio_pin)
        inputs,_=read_pinned(path_under(radio_dir,'wireless-inputs.json'),radio['wireless_inputs_sha256'])
        work=get(radio_dir,'work')
        proof,obj,_,_,release=r.proof(args.kernel_pin,work)
        require(inputs['proof']==proof and proof['source_lock_sha256']==radio['source_lock_sha256']==native['source_lock_sha256']
                and release==lock['kernel'],'Current radio inputs differ')
        for tag in ('mt76','backports'):
            require(digest(path_under(radio_dir,tag+'-inputs.jsonl'))==proof['source_records'][tag]['sha256'],
                    'Radio source table differs: '+tag)
        raw=r.radio.products(obj,work,release)
        require(raw==radio['raw'],'Raw module or export graph drift')
        abi_dir,fw_dir,wifi_dir=(get(stage,n) for n in ('abi-current-a','firmware-current-a','wifi-current-a'))
        abi,fw,wf=(read_pinned(path_under(d,'result.json'),native[k]['receipt_sha256'])[0] for d,k in
                   ((abi_dir,'kernel_package_abi'),(fw_dir,'checked_firmware'),(wifi_dir,'wifi_scripts')))
        require(all(x['source_lock_sha256']==native['source_lock_sha256'] for x in (abi,fw,wf)),'Wrong native inputs')
        af=path_under(abi_dir,'kernel-meta/.vermagic')
        require(digest(af)==abi['abi_file_sha256'] and af.read_text().strip()==abi['abi'],'Wrong native package ABI')
        fapk=only_apk(fw_dir,fw['archive_sha256']);wapk=only_apk(wifi_dir,wf['archive_sha256'])
        out=r.link.output_name(r.link.SCRATCH,args.name);out.mkdir()
        save(out/'admission.json',budget)
        pk=apk.new_work(out,'packages')
        kr=path_under(obj.parent,'kernel-result.json');rr=path_under(radio_dir,'wireless-result.json')
        catalog=packages.install_set(pk,build,obj,work,release,af,dict(linux=kr,mt76=rr,mac80211=rr),
                                     raw['dependency_closure'],proof['source_records']['mt76']['sha256'])
        save(pk/'result.json',catalog);package_pin=digest(pk/'result.json')
        catalog,_=read_pinned(pk/'result.json',package_pin)
        check=apk.new_work(out,'postflight')
        installed=deploy.resolve_packages(check,build,obj,pk,catalog,raw['dependency_closure'],work)
        _,pair=apk.verify_firmware_archive(build,check,fapk,fw['files'],check/'checked-pair')
        wifi_files=wifi_readback(build,check,wapk,wf)
        external=set(installed['external_packages'])
        require({'wifi-scripts',apk.FIRMWARE} <= external and installed['autoload_verified'],'Incomplete external package graph')
        require(digest(kr)==args.kernel_pin and digest(rr)==args.radio_pin and
                digest(r.ROOT/'firmware/source-lock.json')==native['source_lock_sha256'] and
                r.radio.products(obj,work,release)==raw,'Postflight raw products changed')
        save(out/'producer.json',dict(format='w1700k-rebased-module-producer-v1',source_lock_sha256=native['source_lock_sha256'],
             kernel_source_lock_sha256=proof['kernel_source_lock_sha256'],kernel_inputs_sha256=r.INPUT,
             kernel_receipt_sha256=args.kernel_pin,wireless_receipt_sha256=args.radio_pin,
             wireless_inputs_sha256=radio['wireless_inputs_sha256'],packages_sha256=package_pin,kernel_release=release,
             package_kernel_abi=abi['abi'],checked_pair=pair,firmware_apk_sha256=digest(fapk),wifi_apk_sha256=digest(wapk),
             wifi_scripts=wifi_files,closure=raw['dependency_closure'],package_readback=installed,
             config_only_external_packages=sorted(external-{'wifi-scripts',apk.FIRMWARE}),source_scope_sha256=r.AUDIT,
             paths=dict(kernel=r.KERNEL,radio=args.radio,packages='packages'),raw_module_roots=sorted(raw['linked']),
             modules_loaded=False,full_rv32_replay=False,world=False,hardware=False))
        print('Verified native packages, extracted kmods and receipt:',installed['packages'],installed['extracted_modules'],
              digest(out/'producer.json'),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('radio','radio-pin','kernel-pin','name'):parser.add_argument('--'+name,required=True)
    run(parser.parse_args())

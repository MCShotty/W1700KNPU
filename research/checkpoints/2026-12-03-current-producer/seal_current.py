"""Independently read native inputs; seal kmod packages only after current kernel and radio terminal proof."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

import radio_native as radio
import producer_env as p
import hostapd_support as common
import wifi_current as scripts
import userspace_current as userspace
import kmod_packages as packages
import verify_deployment as deploy

PINS='30f269e7dd984ab02e70a203dc2477f387cc24ea5ca644601d2250c9b9abdc15'
INPUTS=p.HERE/'NATIVE-INPUTS.json'


def archive(folder,pin):
    options=list((folder/'out').rglob('*.apk'))
    p.require(len(options)==1,'Expected one archive')
    path=p.path_under(folder,options[0]);p.require(p.digest(path)==pin,'Package changed')
    return path


def native(work):
    index,_=p.read_pinned(INPUTS,PINS);lock,build,seed,_,_,_=p.sources()
    p.require(index['format']=='w1700k-current-native-prerequisites-v2' and index['source_lock_sha256']==p.LOCK_PIN and
              index['world'] is False and index['hardware'] is False,'Unexpected input scope')
    base=p.directory(p.SCRATCH,'dec03-2cca-audit');saved={};folders={}
    for key in ('kernel_abi','checked_pair','wifi_scripts','hostapd_common','wifi_userspace'):
        record=index[key];folders[key]=p.directory(base,record['run'])
        d,_=p.read_pinned(p.path_under(folders[key],'result.json'),record['receipt_sha256'])
        p.require(d['source_lock_sha256']==p.LOCK_PIN and all(d[k]==v for k,v in record.items()
                  if k not in ('run','receipt_sha256')),'Local input differs: '+key)
        saved[key]=d
    abi=saved['kernel_abi'];meta=p.directory(folders['kernel_abi'],'kernel-meta');af=p.path_under(meta,'.vermagic')
    import package_abi
    p.require(abi['abi']==af.read_text().strip()==package_abi.abi_from_set(p.path_under(meta,'.config.set').read_bytes()) and
              p.digest(af)==abi['abi_file_sha256'] and p.digest(seed)==p.digest(meta/'.config.old')==abi['seed_sha256'] and
              p.digest(meta/'.config.set')==abi['config_sha256'] and p.inventory(p.directory(meta,'user_headers/include'))==abi['user_headers'],
              'Packaging ABI or UAPI headers changed')
    fw=saved['checked_pair'];f=archive(folders['checked_pair'],fw['apk_sha256'])
    _,pair=common.apk.verify_firmware_archive(build,work,f,fw['files'],work/'npu')
    clean=p.directory(base,'current-pair-compile-a')
    compiled,_=p.read_pinned(p.path_under(clean,'result.json'),fw['fresh_pair_receipt_sha256'])
    names={'CODE.bin':'en7581_MT7996_npu_rv32.bin','DATA.bin':'en7581_MT7996_npu_data.bin','manifest.json':'w1700k-npu-pair.json'}
    p.require(fw['component_elfs_recompiled'] is True and compiled['source_lock_sha256']==p.LOCK_PIN and
              compiled['clean_component_elfs']==len(compiled['matching_component_elfs'])==21 and
              all(v is True for v in compiled['matching_component_elfs'].values()) and
              compiled['full_code_and_data_identical'] is True and compiled['identical_manifest'] is True and
              set(compiled['output_files'])==set(names) and
              all(p.digest(p.path_under(clean,'logical/checked-pair/'+k))==compiled['output_files'][k]==pair[v]
                  for k,v in names.items()),'Clean firmware and native archive do not match')
    wf=saved['wifi_scripts'];w=archive(folders['wifi_scripts'],wf['archive_sha256'])
    wanted,recipe=scripts.roster(build,lock);wifi=scripts.wifi.readback(build,work,w,wanted)
    p.require(recipe==wf['recipe_sha256'] and all(wf[k]==v for k,v in wifi.items()),'Wi-Fi readback drift')
    hw=saved['hostapd_common'];h=archive(folders['hostapd_common'],hw['apk_sha256'])
    hmeta=common.user.metadata(h);dest=work/'hostapd';common.apk.extract(build,work,h,dest)
    payload=common.user.archive_readback(hmeta,dest);selected=hw['files'];listing='lib/apk/packages/hostapd-common.list'
    p.require(set(payload)=={v['path'] for v in selected.values()}|{listing} and
              all(payload[v['path']]==dict(sha256=v['sha256'],mode=v['mode']) for v in selected.values()) and
              hmeta['info']['version']==hw['version'] and hw['daemon_built'] is False and
              (dest/listing).read_text().splitlines()==sorted('/'+r['path'] for r in selected.values()),'Wrong support payload')
    ur=saved['wifi_userspace'];folder=folders['wifi_userspace']
    old,_=p.read_pinned(p.path_under(p.SCRATCH,'rebase-ff3d-20261202/selected-userspace-d/result.json'),userspace.PRIOR)
    p.require(ur['predecessor_receipt_sha256']==userspace.PRIOR and ur['packages'].keys()==old['packages'].keys()==
              {n for n,_,_ in common.user.RECIPES},'Unexpected userspace roster')
    archives={common.apk.FIRMWARE:f,'hostapd-common':h};wanted={common.apk.FIRMWARE:fw['version'],'hostapd-common':hw['version']}
    for n,row in ur['packages'].items():
        prior=old['packages'][n];u=p.path_under(folder,row['archive']);meta=common.user.metadata(u);dst=work/('user-'+n)
        common.apk.extract(build,work,u,dst)
        p.require(row['full_archive_identical'] is True and p.digest(u)==row['sha256']==prior['sha256'] and
                  meta['info']['name']==row['identity']==prior['identity'] and meta['info']['version']==row['version']==prior['version']
                  and common.user.archive_readback(meta,dst)==prior['payload'],'Wrong userspace archive: '+n)
        archives[n]=u;wanted[row['identity']]=row['version']
    _,host=common.apk.tools_for_build();solved,denied=userspace.solve(build,work,host,archives,wanted)
    p.require(solved==ur['solved'] and denied==ur['rejected_missing'] and ur['packages_installed'] is False and
              ur['network_settings_applied'] is False,'Unexpected dependency solution')
    return dict(source_lock_sha256=p.LOCK_PIN,native_inputs_sha256=PINS,package_kernel_abi=abi['abi'],uapi=abi['user_headers'],
                checked_pair=pair,checked_apk_sha256=p.digest(f),wifi_apk_sha256=p.digest(w),wifi_files=wifi['files'],
                project_wifi_files=len(wifi['project_paths']),hostapd_common_apk_sha256=p.digest(h),support_files=len(selected),
                clean_rv32_component_elfs=compiled['clean_component_elfs'],userspace_apks={n:r['sha256'] for n,r in ur['packages'].items()},
                offline_solved=solved,rejected_missing=denied,reextracted_apks=3+len(ur['packages']),
                scripts_executed=False,network_settings_applied=False,hardware=False),build,af


def seal(args):
    kr=p.directory(p.SCRATCH,args.kernel)
    p.require((kr/'kernel-result.json').is_file(),'Current kernel is not terminal; no kmod package was produced')
    rr=p.directory(p.SCRATCH,args.radio)
    p.require((rr/'wireless-result.json').is_file(),'Current radio is not terminal; no kmod package was produced')
    cfg=SimpleNamespace(name=args.radio,kernel=args.kernel,kernel_input=args.kernel_input,
                        kernel_result=args.kernel_result,verify=args.radio_result)
    with ExitStack() as held:
        p.replay.acquire_writers(held)
        held.enter_context(common.small_lock(p.directory(p.SCRATCH,'dec03-2cca-audit')))
        budget=p.admission(4<<30)
        result,proof,obj,raw_work,release=radio.verified(cfg);raw=result['raw']
        out=p.link.output_name(p.SCRATCH,args.name);out.mkdir();p.save(out/'admission.json',budget)
        check=common.apk.new_work(out,'native-inputs');scope,build,af=native(check)
        pk=common.apk.new_work(out,'packages')
        catalog=packages.install_set(pk,build,obj,raw_work,release,af,dict(linux=kr/'kernel-result.json',
                  mt76=rr/'wireless-result.json',mac80211=rr/'wireless-result.json'),raw['dependency_closure'],
                  proof['prepared']['mt76']['sha256'])
        p.save(pk/'result.json',catalog);pin=p.digest(pk/'result.json')
        post=common.apk.new_work(out,'postflight')
        installed=deploy.resolve_packages(post,build,obj,pk,catalog,raw['dependency_closure'],raw_work)
        external=set(installed['external_packages']);qualified={common.apk.FIRMWARE,'wifi-scripts','hostapd-common','iw','wireless-regdb'}
        p.require(qualified==external and installed['autoload_verified'] is True and catalog['package_kernel_abi']==scope['package_kernel_abi']
                  and p.digest(kr/'kernel-result.json')==args.kernel_result and p.digest(rr/'wireless-result.json')==args.radio_result
                  and p.digest(p.LOCK)==p.LOCK_PIN and radio.radio.products(obj,raw_work,release)==raw,'Producer drift or incomplete external graph')
        p.save(out/'producer.json',dict(format='w1700k-current-native-module-producer-v1',**scope,kernel_run=args.kernel,
               kernel_inputs_sha256=args.kernel_input,kernel_result_sha256=args.kernel_result,radio_run=args.radio,
               wireless_result_sha256=args.radio_result,package_catalog_sha256=pin,closure=raw['dependency_closure'],
               package_readback=installed,external_not_qualified_by_this_seal=sorted(external-qualified),
               modules_loaded=False,full_current_raw_matrix=False,world=False))
        print('Current module producer:',p.digest(out/'producer.json'))


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__);cli.add_argument('--preflight',action='store_true')
    for n in ('name','kernel','kernel-input','kernel-result','radio','radio-result'):cli.add_argument('--'+n)
    args=cli.parse_args()
    if args.preflight:
        with TemporaryDirectory(dir=p.directory(p.SCRATCH,'dec03-2cca-audit')) as tmp:
            proof,_,_=native(Path(tmp));print(json.dumps(dict(**proof,modules_linked_by_preflight=False,world=False),indent=2))
    elif not all((args.name,args.kernel,args.kernel_input,args.kernel_result,args.radio,args.radio_result)):
        cli.error('Pass named current kernel and radio runs with independently verified terminal pins')
    else:seal(args)

"""Make the selected native NPU APK from current reassembly output and verify the extracted bytes."""
import argparse
import shutil
import subprocess

import hostapd_support as common
from producer_env import AUDIT,AUDIT_PIN,HOST,ROOT,LOCK_PIN,SCRATCH,digest,directory,path_under,read_pinned,require,save,sources

apk=common.apk
NAME=apk.FIRMWARE
REASSEMBLY='f4545d4d77867bd7b1ae0dc2057212a8781be6143343a7cef07571ed2bd1fc82'
MANIFEST='9477d41f2d6af41e2968886a17dd7adb9cb035e66c21bbfb3ceb8373cdd43ad6'
PREVIOUS='080df967503e333a1cf831166c2bc0a85d746920a9c1ab91dc119b960525644f'
FILES=dict([('CODE.bin','en7581_MT7996_npu_rv32.bin'),('DATA.bin','en7581_MT7996_npu_data.bin'),
            ('manifest.json','w1700k-npu-pair.json')])
RECIPE='package/firmware/linux-firmware'


def run(name,budget,fresh_run=None,fresh_pin=None):
    _,build,_,_,_,_=sources();a=directory(SCRATCH,'dec03-2cca-audit')
    if fresh_run is None:
        require(fresh_pin is None,'Fresh run and receipt must be supplied together')
        pair=directory(a,'current-pair-a')
    else:
        clean=directory(a,fresh_run);fresh,_=read_pinned(path_under(clean,'result.json'),fresh_pin)
        inputs,_=read_pinned(path_under(clean,'inputs.json'),fresh['inputs_sha256'])
        require(inputs['source_lock_sha256']==fresh['source_lock_sha256']==LOCK_PIN and inputs['clean_output'] is True and
                fresh['identical_manifest'] is True and fresh['clean_component_elfs']==len(fresh['matching_component_elfs'])==21 and
                all(v is True for v in fresh['matching_component_elfs'].values()) and
                len(fresh['matching_host_files'])==2 and all(v is True for v in fresh['matching_host_files'].values()) and
                fresh['full_code_and_data_identical'] is True and fresh['old_checkout_changed'] is False,'Unqualified clean build')
        pair=directory(clean,'logical/checked-pair')
        require(all(digest(path_under(pair,n))==pin for n,pin in fresh['output_files'].items()),'Clean payload changed')
    assembly,ap=read_pinned(path_under(a,'current-pair-reassembly.json'),REASSEMBLY)
    require(assembly['source_lock_sha256']==LOCK_PIN and assembly['component_manifest_sha256']==MANIFEST and
            assembly['full_pair_byte_identical'] is True and assembly['component_elfs_recompiled'] is False,'Wrong reassembly')
    expected={FILES[n]:v for n,v in [('CODE.bin',assembly['code']['sha256']),('DATA.bin',assembly['data']['sha256']),('manifest.json',MANIFEST)]}
    audit,_=read_pinned(AUDIT,AUDIT_PIN);tree=audit['source']['exports']['openwrt']['trees'][1]
    recipes={}
    for n in ('Makefile','airoha.mk'):
        f=path_under(build,RECIPE+'/'+n);orig=subprocess.check_output(['git','-C',build,'show',tree+':'+RECIPE+'/'+n])
        require(orig==f.read_bytes(),'Firmware package recipe changed');recipes[n]=digest(f)
    literal=(build/RECIPE/'airoha.mk').read_text().split('define Package/'+NAME+'/install\n')[1].split('\nendef')[0]
    require(all(literal.count('$(TOPDIR)/bin/npu-checked/'+n)==1 for n in expected) and './files/' not in literal,
            'Expected exactly the checked pair install')
    # The retained manifest names its actual component and original-input locations in the host checkout.
    # Match every project source again in the selected worktree before invoking the identical native stager.
    manifest,_=read_pinned(pair/'manifest.json',MANIFEST)
    for n,v in manifest['inputs'].items():
        if not n.startswith('.local/'):require(digest(path_under(ROOT,n))==v,'Different selected firmware input: '+n)
    require(digest(path_under(ROOT,'tools/build_firmware.py'))==digest(path_under(HOST,'tools/build_firmware.py')),'Different stager')
    work=apk.new_work(a,name);save(work/'admission.json',budget);private=work/'bin/pair';private.mkdir(parents=True)
    for n,v in FILES.items():
        f=path_under(pair,n);require(digest(f)==expected[v],'Wrong emitted file')
        shutil.copyfile(f,private/n)
    staged=apk.stage_checked_pair(work,private,'reassembly')
    def args(folder):
        obj=folder/'firmware-obj';obj.mkdir()
        return apk.make_args(build,folder,RECIPE,obj,pair/'manifest.json',['NPU_PACKAGE='+NAME,'npu-package-archive'])
    apk.run_make(build,work,args(work),'native',bins=work/'bin')
    archive,=(work/'out').rglob('*.apk')
    info,files=apk.verify_firmware_archive(build,work,archive,expected,work/'readback')
    require(files==expected,'Wrong native package contents')
    bad=apk.new_work(work,'missing-data');bd=bad/'bin/npu-checked';bd.mkdir(parents=True)
    for key in ('CODE.bin','manifest.json'):shutil.copyfile(private/key,bd/FILES[key])
    attempt=apk.sandbox(build,bad,args(bad),bins=bad/'bin')
    (bad/'denial.log').write_bytes(attempt.stdout)
    require(attempt.returncode!=0 and b'cannot stat' in attempt.stdout and FILES['DATA.bin'].encode() in attempt.stdout and
            not list((bad/'out').rglob('*.apk')),'The selected rule did not reject a missing checked DATA image')
    result=dict(source_lock_sha256=LOCK_PIN,current_reassembly_sha256=ap,recipes=recipes,version=info['version'],files=files,
                staged_manifest_sha256=staged['manifest_sha256'],apk_sha256=digest(archive),predecessor_apk_sha256=PREVIOUS,
                same_archive=digest(archive)==PREVIOUS,verified_acl=True,missing_data_rejected=True,
                fresh_pair_receipt_sha256=fresh_pin,component_elfs_recompiled=fresh_run is not None,
                loader_provisioned=False,world=False,hardware=False)
    save(work/'result.json',result);print('Verified current firmware APK:',digest(work/'result.json'),flush=True)


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__);cli.add_argument('name')
    cli.add_argument('--fresh-run');cli.add_argument('--fresh-pin')
    args=cli.parse_args()
    if bool(args.fresh_run)!=bool(args.fresh_pin):cli.error('Pass both --fresh-run and --fresh-pin')
    common.run_package(args.name,lambda name,budget:run(name,budget,args.fresh_run,args.fresh_pin))

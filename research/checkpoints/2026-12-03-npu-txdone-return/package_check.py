"""Build only the selected OpenWrt NPU APK and inspect its contents, without installing it."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

HOST=Path('/home/captain/W1700KNPU')
sys.path[:0]=[str(HOST/'research/checkpoints/2026-12-02-current-module-link'),str(HOST/'research/checkpoints/2026-12-02-npu-module-build'),
              str(HOST/'tools'),str(HOST/'tests/npu')]
import apk_stage as apk
from build_firmware import require_pair_pins
from successor import LOCK,NEW_MANIFEST
from wire import checked,require

FILES={'code':'en7581_MT7996_npu_rv32.bin','data':'en7581_MT7996_npu_data.bin','manifest':'w1700k-npu-pair.json'}


def workdir(root):
    root.mkdir(mode=0o700)
    for d in ('stage/pkginfo','root','out/packages'):(root/d).mkdir(parents=True)


def run(project,pair,out,*,lock_pin=LOCK,manifest_pin=NEW_MANIFEST,prepared=None,version='20261124-r4'):
    require(out.resolve().is_relative_to(HOST/'.local/npu-build-scratch/native-c2') and not out.exists(),'Fresh scratch required')
    lock=json.loads(checked(project/'firmware/source-lock.json',lock_pin));expected=Path(lock['build_directory'])
    build=project/expected if prepared is None else prepared.resolve(strict=True)
    if prepared is not None:
        require(build.is_relative_to(HOST/'.local/npu-build-scratch/native-c2') and
                build.parts[-len(expected.parts):]==expected.parts,'Not the selected prepared source')
    for name,feed in lock['feeds'].items():
        require(subprocess.check_output(['git','-C',build/'feeds'/name,'rev-parse','HEAD'],text=True).strip()==feed['commit'],
                'Wrong feed revision: '+name)
    require((project/'firmware/build.config').read_bytes()==(build/'.config').read_bytes()
            and subprocess.check_output(['git','-C',build,'rev-parse','HEAD'],text=True).strip()==lock['openwrt']['base'],
            'Wrong OpenWrt source or configuration')
    for n,p in [('openwrt',build),('luci',build/'feeds/luci')]:
        for e in lock[n]['changed_files']:
            f=p/e['path'];checked(f,e['sha256']);require(not f.is_symlink() and f.stat().st_mode&511==int(e['mode'],8),'Wrong source mode')
    for e in lock['component_sources']:
        require(checked(project/e['source'],e['sha256'])==checked(build/e['destination'],e['sha256']),'Component mismatch')
    expected={FILES[k]:v for k,v in lock['checked_npu_pair'].items()}|{FILES['manifest']:manifest_pin}
    bins=pair.parent/'deploy/bin'
    for n,v in expected.items():checked(bins/'npu-checked'/n,v)
    require_pair_pins(lock['checked_npu_pair'],(pair/'CODE.bin').read_bytes(),(pair/'DATA.bin').read_bytes())
    def args(root):
        obj=root/'firmware-obj';obj.mkdir()
        return apk.make_args(build,root,'package/firmware/linux-firmware',obj,pair/'manifest.json',
                             ['NPU_PACKAGE='+apk.FIRMWARE,'npu-package-archive'])
    workdir(out);apk.run_make(build,out,args(out),'native',bins=bins)
    archive,=(out/'out').rglob('*.apk')
    info,files=apk.verify_firmware_archive(build,out,archive,expected,out/'readback',version=version)
    require(files==expected,'Extracted wrong pair')
    bad=out/'missing-data';workdir(bad);incomplete=bad/'bin/npu-checked';incomplete.mkdir(parents=True)
    for n in (FILES['code'],FILES['manifest']):shutil.copyfile(bins/'npu-checked'/n,incomplete/n)
    denied=apk.sandbox(build,bad,args(bad),bins=bad/'bin')
    require(denied.returncode and FILES['data'].encode() in denied.stdout and not list((bad/'out').rglob('*.apk')),
            'A missing selected payload did not prevent packaging')
    return dict(source_lock=lock_pin,archive=archive.name,archive_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),
                bytes=archive.stat().st_size,package=info,extracted=files,missing_data_refused=True,
                exports={n:len(lock[n]['changed_files']) for n in ('openwrt','luci')},components=len(lock['component_sources']),
                full_image=False,installed=False,hardware=False)


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    for n in ('project','pair','output'):cli.add_argument(n,type=Path)
    cli.add_argument('--lock-pin',default=LOCK);cli.add_argument('--manifest-pin',default=NEW_MANIFEST)
    cli.add_argument('--prepared',type=Path,help='independently prepared C-backed copy of the locked tree')
    cli.add_argument('--version',default='20261124-r4',help='expected APK version, independent of archive metadata')
    a=cli.parse_args();doc=run(a.project.resolve(),a.pair.resolve(),a.output.resolve(),
                              lock_pin=a.lock_pin,manifest_pin=a.manifest_pin,prepared=a.prepared,version=a.version)
    with (a.output/'result.json').open('x') as f:json.dump(doc,f,indent=2,sort_keys=True);f.write('\n')
    print(doc['archive'],doc['archive_sha256'])

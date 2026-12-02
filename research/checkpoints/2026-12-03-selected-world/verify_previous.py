"""Reopen the actual r38719 kernel, radio and package producer without relabeling any artifact."""
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from world_inputs import AREA, SCRATCH, digest, need

OLD=SCRATCH/'dec03-2cca-main/research/checkpoints/2026-12-03-current-producer'
sys.path.insert(0,str(OLD))
import seal_current as seal
from producer_env import directory, read_pinned

PRODUCER='a068d6a486cb6c10911fce4b65309a0dca356d18403ec31402f556b90d57d1fd'
CATALOG='1f5d451f61afb668d92ac768206f369c18f35e94a6c3a379e5c3f8a1d1855bf7'
RADIO='2efb9ff953efe94641bab77202d9fcae9a9d27b50442d60f4b046453924c36c6'
KERNEL='c68f9d9e2c24382b64eecb768131de10d8d2c5e6b25c0c4203c8dd0a8bbfd0ef'
INPUT='f8bce804cf8c9b933d8eac6aa454ed3f1a84c46bec53e276da4bf169a9ae258c'


def check():
    package=directory(SCRATCH,'current-2cca-producer-a')
    doc,_=read_pinned(package/'producer.json',PRODUCER)
    catalog,_=read_pinned(package/'packages/result.json',CATALOG)
    args=SimpleNamespace(name='current-2cca-radio-a',kernel='current-2cca-kernel-c',kernel_input=INPUT,kernel_result=KERNEL,verify=RADIO)
    raw,proof,obj,work,release=seal.radio.verified(args)
    need(doc['source_lock_sha256']==raw['source_lock_sha256']==proof['source_lock_sha256']==seal.p.LOCK_PIN and
         doc['wireless_result_sha256']==RADIO and doc['kernel_result_sha256']==KERNEL and doc['kernel_inputs_sha256']==INPUT
         and doc['package_catalog_sha256']==CATALOG and doc['closure']==raw['raw']['dependency_closure'],'Producer identity differs')
    with TemporaryDirectory(dir=AREA) as temp:
        temp=Path(temp);pkg=temp/'prereq';pkg.mkdir();scope,build,af=seal.native(pkg)
        out=temp/'modcheck';out.mkdir()
        back=seal.deploy.resolve_packages(out,build,obj,package/'packages',catalog,doc['closure'],work)
        need(all(doc[k]==v for k,v in scope.items()) and back==doc['package_readback'] and
             catalog['package_kernel_abi']==scope['package_kernel_abi']==af.read_text().strip() and
             set(back['external_packages'])=={seal.common.apk.FIRMWARE,'wifi-scripts','hostapd-common','iw','wireless-regdb'} and
             not doc['external_not_qualified_by_this_seal'] and all(doc[k] is False for k in
             ('modules_loaded','world','hardware','full_current_raw_matrix')),'Catalog or independent dependency/ACL readback changed')
    need(digest(package/'producer.json')==PRODUCER and digest(package/'packages/result.json')==CATALOG,'Inputs changed during readback')
    return dict(source_lock_sha256=doc['source_lock_sha256'],producer_sha256=PRODUCER,catalog_sha256=CATALOG,kernel_sha256=KERNEL,
                radio_sha256=RADIO,wireless_inputs_sha256=raw['wireless_inputs_sha256'],core_modules=len(doc['closure']['modules']),
                load_order=doc['closure']['load_order'],packages=back['packages'],extracted_modules=back['extracted_modules'],
                radio_firmware=back['radio_firmware'],autoload_verified=back['autoload_verified'],
                external_dependencies=back['external_packages'],unqualified_direct_dependencies=doc['external_not_qualified_by_this_seal'],
                prerequisites_reextracted=scope['reextracted_apks'],modules_loaded=False,world=False,hardware=False)


if __name__=='__main__':print(json.dumps(check(),indent=2))

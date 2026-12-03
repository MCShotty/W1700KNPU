"""Run the selected Linux loader C and boot the actual tx4 bytes that it publishes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess

from build_pair import ROOT, SCRATCH, LOGICAL, PUBLIC
from successor import LOCK, NEW_MANIFEST, checked, require

HISTORY=ROOT/'.local/npu-loader-publish-20261010'
PROVIDER='44a71bbe0bbcc6cd5fbb2c412ef746f53a5475a95b8ab789060045ec425b6f66'


def run(project,logical,originals,out,*,reuse=None,loader_pin=None):
    require(not out.exists() and out.is_relative_to(SCRATCH),'Fresh scratch output required')
    lock=json.loads(checked(project/'firmware/source-lock.json',LOCK));pair=logical/'checked-pair'
    manifest=json.loads(checked(pair/'manifest.json',NEW_MANIFEST));pins=lock['checked_npu_pair']
    code,data=[checked(pair/n,pins[k]) for n,k in [('CODE.bin','code'),('DATA.bin','data')]]
    source=SCRATCH/'dec03-e5a5-audit/board-native/linux-airoha_an7581/linux-6.18.64/drivers/net/ethernet/airoha/airoha_npu.c'
    checked(source,PROVIDER)
    for n,pin in manifest['inputs'].items():
        if not n.startswith('.local/'):checked(project/n,pin)
    out.mkdir(mode=0o700);fixtures=out/'fixtures';fixtures.mkdir(mode=0o700)
    load=fixtures/'tx4-loader'
    box=['/usr/bin/bwrap','--unshare-all','--die-with-parent','--ro-bind','/','/','--dev','/dev','--proc','/proc','--tmpfs','/tmp']
    for n in ('tools','tests','firmware'):box+=['--ro-bind',project/n,ROOT/n]
    box+=['--ro-bind',logical,LOGICAL,'--ro-bind',originals,LOGICAL/PUBLIC,
          '--ro-bind',originals,ROOT/'.local/npu-quiescence/firmware','--bind',fixtures,HISTORY,'--chdir',ROOT]
    if reuse is not None:
        require(reuse.resolve().is_relative_to(SCRATCH) and loader_pin,'A pinned local loader receipt is required')
        prior=json.loads(checked(reuse/'result.json',loader_pin))
        require(prior['passed'] and prior['publication_output']['CODE-copied.bin']==pins['code'] and
                prior['inputs'][source.relative_to(ROOT).as_posix()]==PROVIDER,'Wrong published loader')
        for name,pin in prior['publication_output'].items():checked(reuse/'nominal'/name,pin)
        load.mkdir();load=reuse;box+=['--ro-bind',reuse,HISTORY/'tx4-loader']
    env=dict(PATH='/usr/local/bin:/usr/bin:/bin',HOME='/tmp',LC_ALL='C',PYTHONDONTWRITEBYTECODE='1',NPU_EMULATION_TIMEOUT_US='120000000',
             PYTHONPATH=os.pathsep.join(str(ROOT/n) for n in ('tools','tests/npu','tests','.local/npu-reset/python-lib')))
    for stage,args in [('loader',['test_checked_loader.py','--source',source,'--pair',LOGICAL/'checked-pair','--name','tx4-loader']),
                       ('boot',['test_published_loader_native.py','--pair',LOGICAL/'checked-pair','--publication',
                                HISTORY/'tx4-loader/nominal','--name','tx4-boot'])]:
        if stage=='loader' and reuse is not None:continue
        with (out/(stage+'.log')).open('xb') as log:
            p=subprocess.run(box+['/usr/bin/python3','-B',ROOT/'tests/npu'/args[0],*args[1:]],env=env,
                             stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,timeout=650,umask=0o022)
        require(p.returncode==0,'See '+str(out/(stage+'.log')))
    boot=fixtures/'tx4-boot'
    result=json.loads((load/'result.json').read_bytes());actual=json.loads((boot/'result.json').read_bytes())
    c,d=[checked(load/'nominal'/n,result['publication_output'][n]) for n in ('CODE-copied.bin','DATA-published.bin')]
    expected=bytearray(data)
    for pos,n in ((0x6300,48),(0x63a0,8)):expected[pos:pos+n]=d[pos:pos+n]
    require(c==code and d==bytes(expected) and d!=data and result['passed'] and len(result['cases'])==60
            and len(result['rejected_mutants'])==8 and result['inputs'][source.relative_to(ROOT).as_posix()]==PROVIDER
            and actual['passed'] and actual['actual_c_publication_readback'] and actual['raw_pair']
            and actual['post_load_elf_injection'] is False and actual['synthetic_plan_identity_writes'] is False
            and actual['parked']==[1]*8 and len(actual['workers'])==7 and actual['identity_hex']==d[0x63a0:0x63a8].hex()
            and int(actual['request_base'],16)==struct.unpack_from('<I',d,0x6328)[0],'Loader or raw startup differs')
    return dict(source_lock=LOCK,selected_manifest=NEW_MANIFEST,provider_source=PROVIDER,
                cases=len(result['cases']),sanitizers=result['sanitizers'],rejected_loader_controls=len(result['rejected_mutants']),
                published=result['publication_output'],parked=actual['parked'],actual_c_publication=True,post_load_injection=False,
                boot_receipt_sha256=hashlib.sha256((boot/'result.json').read_bytes()).hexdigest(),
                loader_receipt_sha256=hashlib.sha256((load/'result.json').read_bytes()).hexdigest(),
                physical_boot=False,full_cold_reset_matrix=False)


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    for n in ('project','logical','originals','output'):cli.add_argument(n,type=Path)
    cli.add_argument('--reuse-loader',type=Path);cli.add_argument('--loader-pin')
    a=cli.parse_args()
    if bool(a.reuse_loader)!=bool(a.loader_pin):cli.error('Pass both the existing loader directory and receipt hash')
    r=run(a.project.resolve(),a.logical.resolve(),a.originals.resolve(),a.output.resolve(),
          reuse=a.reuse_loader.resolve() if a.reuse_loader else None,loader_pin=a.loader_pin)
    with (a.output/'result.json').open('x') as f:json.dump(r,f,sort_keys=True,indent=2);f.write('\n')
    print('Verified Linux publication and',len(r['parked']),'parked harts.')

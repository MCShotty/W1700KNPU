"""Execute the selected r38721 Linux loader and consume its actual published bytes at raw RV32 reset."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import time

HERE=Path(__file__).resolve().parent
HOST=HERE.parents[2]
sys.path.insert(0,str(HERE.parent/'2026-12-03-selected-world'))
from world_inputs import AREA, BWRAP, CONFIG, LOCK, SAFE, SCRATCH, digest, known, need, save
from source_cache import floors
from world_pair import FILES, MANIFEST, PAIR, PARENT, PUBLIC
from world_build import PAIR as PAIR_PIN

SRC=SCRATCH/'dec03-e5a5-source'
NATIVE=SCRATCH/'dec03-e5a5-audit'
HISTORY=HOST/'.local/npu-loader-publish-20261010'
OLD_PUB='1a12477e2b6dacf3c018d750c33baa86d60ddf4431876ae4f4a95844339047f3'
KERNEL_C=SCRATCH/'current-2cca-kernel-c'


def room(wait_seconds,*,caps=(256<<20,512<<20)):
    import npu_successor_replay as replay
    cg=Path('/sys/fs/cgroup')/Path(Path('/proc/self/cgroup').read_text().strip().split('::',1)[1]).relative_to('/')
    cap=int((cg/'memory.max').read_text())
    need(cap in caps and (cg/'memory.swap.max').read_text().strip()=='0' and
         os.getpriority(os.PRIO_PROCESS,0)>=19,'Unbounded host fixture')
    start=time.monotonic()
    while True:
        state=dict(line.split('=',1) for line in subprocess.check_output(['systemctl','--user','show','w1700k-e5a5-world-a.service',
                   '-p','ActiveState','-p','ControlGroup'],text=True).splitlines())
        growth=0
        if state['ActiveState'] not in ('inactive','failed'):
            group=Path(state['ControlGroup']);need(group.name=='w1700k-e5a5-world-a.service','Unknown world cgroup')
            g=Path('/sys/fs/cgroup')/group.relative_to('/');lim=int((g/'memory.max').read_text())
            fields=dict(line.split() for line in (g/'memory.stat').read_text().splitlines())
            need(lim==1536<<20 and (g/'memory.swap.max').read_text().strip()=='0','Unknown simultaneous compiler budget')
            growth=max(0,lim-int(fields['anon']))
        own=dict(line.split() for line in (cg/'memory.stat').read_text().splitlines())
        required=(2<<30)+max(0,cap-int(own['anon']))+growth
        win=int(replay.command(['powershell.exe','-NoProfile','-NonInteractive','-Command',
            '[Math]::Min([long](Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory * 1024,'
            ' [long](Get-CimInstance Win32_PerfFormattedData_PerfOS_Memory).AvailableBytes)']))
        linux=int(next(l.split()[1] for l in Path('/proc/meminfo').read_text().splitlines() if l.startswith('MemAvailable:')))*1024
        if min(win,linux)>required:
            return dict(cap=cap,required=required,available_guest=linux,available_windows=win,world_remaining=growth,**floors(200<<20))
        need(time.monotonic()-start<wait_seconds,f'Admission denied: Windows {win}, guest {linux}, required {required}')
        time.sleep(12)


def run(name,wait_seconds):
    need(SAFE.fullmatch(name),'Unsafe name')
    budget=room(wait_seconds);pairroot=AREA/'current-pair-a';stage=json.loads(known(pairroot/'result.json',PAIR_PIN).read_bytes())
    proof=json.loads(known(SRC/'research/checkpoints/2026-12-03-upstream-realtek/NATIVE.json',
                          '4e61acd460c39d0cd6c6629ad3a54a7262a86322338315bc367eb7c006155bfa').read_bytes())
    need(stage['source_lock_sha256']==proof['source_lock_sha256']==LOCK and not proof['prepared']['kernel']['changed_other'],
         'Wrong selected Linux source cohort')
    for root in (HOST,SRC):known(root/'firmware/source-lock.json',LOCK)
    base=NATIVE/'board-native/linux-airoha_an7581/linux-6.18.64';rel='drivers/net/ethernet/airoha/airoha_npu.c';source=base/rel
    # On this target no real kernel source changed between the tree inventories; recover the exact file anchor from the old one.
    before=proof['prepared']['kernel']['before'];rows=known(KERNEL_C/'kernel-inputs.jsonl',before['sha256'])
    with rows.open() as f:
        want,=(row for n,row in map(json.loads,f) if n==rel)
    known(source,want['sha256'])
    published=json.loads(known(HISTORY/'ff3d-loader-a/result.json',OLD_PUB).read_bytes());native=pairroot/'logical/checked-pair'
    known(native/'manifest.json',MANIFEST)
    for n,(alias,original,pin) in FILES.items():
        known(native/n,pin);known(pairroot/'originals'/alias,original)
        known(pairroot/'logical/deploy/bin/fresh/package'/alias,pin)
    run=AREA/name;run.mkdir(mode=0o700);output=run/'fixtures';output.mkdir(mode=0o700);save(run/'admission.json',budget)
    box=[known(HOST/'.local/npu-bwrap-xino-20261021/bin/bwrap',BWRAP),'--unshare-all','--die-with-parent','--ro-bind','/','/',
         '--tmpfs','/tmp','--proc','/proc','--dev','/dev']
    for x in ('tools','tests','firmware'):box+=['--ro-bind',SRC/x,HOST/x]
    box+=['--ro-bind',pairroot/'logical',PARENT,'--ro-bind',pairroot/'originals',PARENT/PUBLIC,
          '--ro-bind',pairroot/'originals',HOST/'.local/npu-quiescence/firmware','--bind',output,HISTORY,'--chdir',HOST]
    env=dict(PATH='/usr/local/bin:/usr/bin:/bin',HOME='/tmp',LC_ALL='C',PYTHONDONTWRITEBYTECODE='1',
             PYTHONPATH=os.pathsep.join(str(HOST/p) for p in ('tools','tests/npu','tests','.local/npu-reset/python-lib')))
    for kind,args in [('loader',['test_checked_loader.py','--source',source,'--pair',PAIR,'--name','selected-loader']),
                      ('boot',['test_published_loader_native.py','--pair',PAIR,'--publication',HISTORY/'selected-loader/nominal','--name','selected-boot'])]:
        with (run/(kind+'.log')).open('xb') as log:
            ret=subprocess.run(box+['/usr/bin/python3','-B',HOST/'tests/npu'/args[0],*args[1:]],env=env,stdin=subprocess.DEVNULL,
                              stdout=log,stderr=subprocess.STDOUT,timeout=600,umask=0o022)
        need(ret.returncode==0,'Failed '+kind+'; see '+str(run/(kind+'.log')))
    load=output/'selected-loader';raw=output/'selected-boot';ld=json.loads((load/'result.json').read_bytes());boot=json.loads((raw/'result.json').read_bytes())
    need(ld['passed'] and ld['cases']==published['cases'] and len(ld['cases'])==60 and
         [(x['name'],x['case'],x['exit_code']) for x in ld['rejected_mutants']]==
         [(x['name'],x['case'],x['exit_code']) for x in published['rejected_mutants']] and len(ld['rejected_mutants'])==8 and
         ld['inputs'][source.relative_to(HOST).as_posix()]==digest(source) and ld['publication_output']==published['publication_output'],
         'Provider publication or its negative controls differ')
    for n,pin in ld['publication_output'].items():known(load/'nominal'/n,pin)
    data=(load/'nominal/DATA-published.bin').read_bytes();code=(load/'nominal/CODE-copied.bin').read_bytes()
    need(hashlib.sha256(code).hexdigest()==stage['staged'][FILES['CODE.bin'][0]] and data!=(native/'DATA.bin').read_bytes() and
         boot['passed'] and boot['actual_c_publication_readback'] and boot['raw_pair'] and not boot['synthetic_plan_identity_writes']
         and not boot['post_load_elf_injection'] and boot['parked']==[1]*8 and len(boot['workers'])==7 and
         boot['identity_hex']==data[0x63a0:0x63a8].hex() and int(boot['request_base'],16)==struct.unpack_from('<I',data,0x6328)[0],
         'Raw boot did not adopt the actual published state')
    save(run/'result.json',dict(source_lock_sha256=LOCK,fresh_pair_sha256=PAIR_PIN,kernel_provider_sha256=digest(source),
         loader_receipt_sha256=digest(load/'result.json'),boot_receipt_sha256=digest(raw/'result.json'),publication=ld['publication_output'],
         nominal=ld['cases'][0],cases=len(ld['cases']),rejected_mutants=[x['name'] for x in ld['rejected_mutants']],
         parked=boot['parked'],request_base=boot['request_base'],identity_hex=boot['identity_hex'],
         actual_c_publication=True,synthetic_postload_writes=False,physical_dma=False,hardware=False,world_binary_bound=False))
    print('Provider and raw startup:',digest(run/'result.json'),flush=True)


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__);cli.add_argument('name');cli.add_argument('--wait-admission',type=int,default=0)
    a=cli.parse_args();need(0<=a.wait_admission<=900,'Invalid admission wait');run(a.name,a.wait_admission)

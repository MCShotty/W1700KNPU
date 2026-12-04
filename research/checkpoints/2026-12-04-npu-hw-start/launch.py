"""Start a device-isolated fresh pair and submit pinned local regression inputs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

HERE=Path(__file__).resolve().parent;PRE=HERE.parent/'2026-12-04-rro-constructor'
sys.path.insert(0,str(PRE))
import launch_constructor as prev
ROOT,need,sha=prev.ROOT,prev.old.need,prev.old.sha
AREA=prev.AREA.parent/'npu-hw-start'
BASE=prev.AREA/'full-d'
FROZEN='047deeb72b919ebb491d79b3d95a14cd5f71da532094a730c9574d628464219d'
EVID='44f550ab86fa7f677ed26b473fb6ed388e6c35b745408996ce775041091a928f'


def launch(out,extended=False,current=False):
    prev.space();need(sha(PRE/'EVIDENCE.json')==EVID and sha(BASE/'inputs.json')==FROZEN,'Wrong predecessor')
    pins=json.loads((BASE/'inputs.json').read_bytes());out.mkdir();proof=out/'proof';proof.mkdir()
    (out/'trials').mkdir();files=out/'inputs';files.mkdir();binds=[]
    limit=3600 if extended else 1500
    if extended:
        (out/'budget.json').write_text(json.dumps(dict(seconds=limit,trials=1,profile='packet-scan',cpu_percent=100,
            memory=192<<20,swap=0,reason='Measured incremental INODE publication on a single owner'))+'\n')
    for name in ('live.py','launch.py','fast_publish.c'):
        src=HERE/name;pin=sha(src);pins[str(src.relative_to(ROOT))]=pin
        (files/pin).write_bytes(src.read_bytes());(files/pin).chmod(0o444)
    entry=HERE/'live.py'
    if current:
        cur=HERE.parent/'2026-12-04-tx6p3-activation'
        entry=cur/'cohort.py'
        receipt=HERE.parent/'2026-12-04-pcie-tail-credits/TX6P3.json'
        check=json.loads(receipt.read_bytes())
        new_lock=ROOT/'firmware/source-lock.json'
        lock_bytes=new_lock.read_bytes()
        if hashlib.sha256(lock_bytes).hexdigest()!=check['source_lock']:
            lock_bytes=subprocess.check_output(['git','show','db82588c9ea9a3efa61a84ea0a0221aab3ab2645:firmware/source-lock.json'],cwd=ROOT)
        need(extended and hashlib.sha256(lock_bytes).hexdigest()==check['source_lock'] and
             pins['firmware/source-lock.json']==check['parent_lock'],'Wrong initial cohort selection')
        pin=check['source_lock'];pins['firmware/source-lock.json']=pin
        (files/pin).write_bytes(lock_bytes);(files/pin).chmod(0o444)
        for src in (entry,cur/'stages_r5.py',HERE/'stages.py',HERE/'packet_lane.py',receipt,
                    AREA/'rro-fix-a/mt7996e.ko',AREA/'rro-fix-a/module.json',
                    AREA/'tail-c/proof/result.json'):
            pin=sha(src);pins[str(src.relative_to(ROOT))]=pin
            if not (files/pin).exists():(files/pin).write_bytes(src.read_bytes());(files/pin).chmod(0o444)
        (out/'cohort.json').write_text(json.dumps(dict(lock=check['source_lock'],radio=check['module']['module'],
                                                   predecessor=check['parent_lock']))+'\n')
    lib=ROOT/'.local/npu-reset/python-lib/unicorn'
    cc=['cc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC','-I'+str(PRE),'-I'+str(lib/'include'),
        HERE/'fast_publish.c','-L'+str(lib/'lib'),'-l:libunicorn.so.2','-o']
    so=out/'publication.so';subprocess.run([*cc,so],check=True);subprocess.run([*cc,out/'publication-check.so'],check=True)
    need(sha(so)==sha(out/'publication-check.so'),'Unstable publication observer build')
    pin=sha(so);(files/pin).write_bytes(so.read_bytes());(files/pin).chmod(0o444);pins[str(so.relative_to(ROOT))]=pin
    for name,pin in pins.items():
        src=ROOT/name;dst=files/pin if (files/pin).is_file() else BASE/'inputs'/pin
        need(src.resolve().is_relative_to(ROOT) and dst.is_file() and sha(dst)==pin,'Missing frozen input: '+name)
        binds+=['--ro-bind',dst,src]
    (out/'inputs.json').write_text(json.dumps(pins,sort_keys=True,indent=2)+'\n')
    s=prev.old.S;logical=s/'openwrt-upgrade-20261202';pair=s/'dec03-r38728-cold-probe/pair-main-a/logical'
    orig=s/'dec03-e5a5-audit/selected-world/current-pair-a/originals'
    py=':'.join(str(ROOT/p) for p in ('tools','tests','tests/npu','.local/npu-reset/python-lib'))
    proc=subprocess.run(['systemd-run','--user','--wait','--service-type=exec','--unit=w1700k-tx4-joint-hw-'+out.name,
        '-p','Nice=19','-p','CPUQuota=100%','-p','MemoryMax=192M','-p','MemorySwapMax=0','-p','RuntimeMaxSec='+str(limit),
        '-p','UMask=0077','-p','StandardOutput=file:'+str(out/'run.log'),'-p','StandardError=inherit',
        '--working-directory='+str(ROOT),'--setenv=WSL_DISTRO_NAME','--setenv=WSL_INTEROP',
        '--setenv=PATH=/usr/bin:/bin:/mnt/c/Windows/System32/WindowsPowerShell/v1.0',
        'taskset','-c','1','/usr/bin/python3','-B',HERE.parent/'2026-12-03-tx4-stop-ownership/admit.py',
        'bwrap','--unshare-all','--die-with-parent','--ro-bind','/','/','--dev','/dev','--proc','/proc','--tmpfs','/tmp',
        '--ro-bind',pair,logical,'--ro-bind',orig,logical/'official/extracted/lib/firmware/airoha',
        '--ro-bind',orig,ROOT/'.local/npu-quiescence/firmware',*binds,'--bind',proof,proof,'--chdir',ROOT,
        '/usr/bin/env','-i','HOME=/tmp','PATH=/usr/bin:/bin','LC_ALL=C','PYTHONPATH='+py,
        'NPU_EMULATION_TIMEOUT_US=120000000','/usr/bin/python3','-B',entry,proof])
    need(proc.returncode==0,'Guest stopped: '+str(out/'run.log'))


def submit(out,number,profile):
    if (out/'budget.json').exists():need(number==1 and profile=='packet-scan','Single measured-scan trial only')
    need(1<=number<=12,'Trial outside range');d=out/'trials'/f'{number:02d}';d.mkdir()
    selected=HERE.parent/'2026-12-04-tx6p3-activation' if (out/'cohort.json').is_file() else None
    for name,src in [('stages.py',selected/'stages_r5.py' if selected else HERE/'stages.py'),
                     ('radio.o',AREA/'build/radio.o'),('layout.json',AREA/'build/layout.json')]:
        b=src.read_bytes();(d/name).write_bytes(b);(d/name).chmod(0o444)
    extra={}
    if profile in ('traffic','packet','packet-scan'):
        for name in ('cold_scope.py','fast_regs.c','pci_window.py'):
            p=d/name;p.write_bytes((HERE/name).read_bytes());p.chmod(0o444);extra[name]=sha(p)
    if profile=='packet-scan':
        for name in ('scan.so','scan-build.json'):
            p=d/name;p.write_bytes((AREA/'build'/name).read_bytes());p.chmod(0o444);extra[name]=sha(p)
    if profile in ('packet','packet-scan'):
        for name in ('packet_lane.py','kernel.elf','packet.elf','packet-layout.json'):
            src=(selected/'probe.py' if selected else HERE/name) if name.endswith('.py') else AREA/'build'/name
            p=d/name;p.write_bytes(src.read_bytes());p.chmod(0o444);extra[name]=sha(p)
    (d/'profile.json').write_text(json.dumps(dict(profile=profile,extra=extra),sort_keys=True)+'\n')
    pins={name:sha(d/name) for name in ('stages.py','radio.o','layout.json','profile.json')}
    tmp=d.with_suffix('.part');tmp.write_text(json.dumps(pins,sort_keys=True)+'\n');tmp.rename(d.with_suffix('.json'))
    print('Published local trial',number,profile,pins['stages.py'])


def retry(out,number,case,guard=False):
    need(1<=number<=12 and 2<=case<=8,'Invalid packet retry')
    d=out/'trials'/f'{number:02d}';need(json.loads((d/'profile.json').read_bytes())['profile'] in ('packet','packet-scan'),'Not a packet trial')
    src=d/f'packet-{case:02d}.py'
    current=(out/'cohort.json').is_file()
    need(not current or not guard,'Use the whole r5 module in the current run')
    data=((HERE.parent/'2026-12-04-tx6p3-activation/probe.py') if current else HERE/'packet_lane.py').read_bytes()
    if guard:
        token=b'R5_TRIAL = False\n';need(data.count(token)==1,'Missing r5 inspection switch')
        data=data.replace(token,b'R5_TRIAL = True\n')
    with src.open('xb') as f:f.write(data)
    src.chmod(0o444);m=src.with_suffix('.part')
    with m.open('x') as f:f.write(json.dumps(sha(src))+'\n')
    m.rename(src.with_suffix('.json'))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=('run','submit','retry','finish'));p.add_argument('label')
    p.add_argument('--case',type=int)
    p.add_argument('--single-extended',action='store_true')
    p.add_argument('--tx6p3',action='store_true',help='Select the full r5 radio and current source lock')
    p.add_argument('--check-r5',action='store_true')
    p.add_argument('--number',type=int);p.add_argument('--profile',choices=('queues','start','traffic','packet','packet-scan'),default='start');a=p.parse_args()
    need(re.fullmatch('[a-z][a-z0-9-]{0,16}',a.label) and AREA.resolve()==AREA,'Invalid destination')
    os.umask(0o077);out=AREA/a.label
    need(not a.single_extended or a.action=='run','The budget is selected only at launch')
    need(not a.check_r5 or a.action=='retry','The r5 comparison is an independently pinned hardware branch')
    need(not a.tx6p3 or a.action=='run' and a.single_extended,'Current cohort needs one extended launch')
    if a.action=='run':launch(out,a.single_extended,a.tx6p3)
    elif a.action=='submit':submit(out,a.number,a.profile)
    elif a.action=='retry':retry(out,a.number,a.case,a.check_r5)
    else:(out/'trials/finish').touch(exist_ok=False)

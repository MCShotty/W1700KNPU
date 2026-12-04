"""Start a device-isolated fresh pair and submit pinned local regression inputs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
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
R5DIR=HERE.parent/'2026-12-04-tx6p3-activation'
R6DIR=HERE.parent/'2026-12-04-tx6p4-pending-stop'
R6LOCK='f2225f0dfcd6369f5b4e732742897db7d0cad497e55c7ee66d1d8a7d6bc2e446'
R7DIR=HERE.parent/'2026-12-04-tx7-joint-irq'
TX7LOCK='fcc181b2e143dc356b20aa516f3241e7c1846b90bb40655e498711649dd4d105'


def profile_dir(out):
    p=out/'cohort.json'
    if not p.is_file():return None
    lock=json.loads(p.read_bytes())['lock']
    if lock==TX7LOCK:return R7DIR
    if lock==R6LOCK:return R6DIR
    need(lock==json.loads((R5DIR/'TX6P4.json').read_bytes())['parent_lock'],'Unknown frozen cohort')
    return R5DIR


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
    entry=HERE/'live.py';new_pair=None;overrides={}
    if current:
        successor=current in ('r6','r7');cur=R5DIR
        entry=cur/'cohort.py'
        receipt=HERE.parent/'2026-12-04-pcie-tail-credits/TX6P3.json'
        check=json.loads(receipt.read_bytes())
        snapshot='db82588c9ea9a3efa61a84ea0a0221aab3ab2645'
        extra=[]
        if successor:
            extra=[entry,receipt,cur/'CURRENT.json',cur/'TX6P4.json',cur/'probe.py',
                   AREA/'radio-hold-b/mt7996e.ko',AREA/'radio-hold-b/module.json',
                   AREA/'r6-caller/caller.elf',AREA/'r6-caller/caller.json',
                   AREA/'current-a/proof/result.json',R6DIR/'stages_r6.py']
            entry=R6DIR/'r6_cohort.py';new=json.loads((cur/'TX6P4.json').read_bytes())
            need(new['parent_lock']==check['source_lock'] and new['source_lock']==R6LOCK,'Wrong successor')
            snapshot='129027ceabeaf8d48b3a0c5cdb9ecb7c7beba64e'
        new_lock=ROOT/'firmware/source-lock.json'
        lock_bytes=new_lock.read_bytes()
        need(pins['firmware/source-lock.json']==check['parent_lock'],'Wrong constructor baseline')
        if successor:check=new
        cohort=dict(lock=check['source_lock'],radio=check['module']['module'],predecessor=check['parent_lock'])
        if current=='r7':
            tx7=runpy.run_path(str(R7DIR/'inputs.py'));cohort,overrides=tx7['freeze']()
            need(cohort['predecessor']==R6LOCK and cohort['lock']==TX7LOCK,'Wrong TX7 cohort')
            extra.append(entry);entry=R7DIR/'cohort7.py';new_pair=tx7['PAIR']/'logical'
            snapshot='3eb6535dab66369ec8f1a9960509ed591083eab5'
        if hashlib.sha256(lock_bytes).hexdigest()!=cohort['lock']:
            lock_bytes=subprocess.check_output(['git','show',snapshot+':firmware/source-lock.json'],cwd=ROOT)
        need(extended and hashlib.sha256(lock_bytes).hexdigest()==cohort['lock'],'Wrong initial cohort selection')
        pin=cohort['lock'];pins['firmware/source-lock.json']=pin
        (files/pin).write_bytes(lock_bytes);(files/pin).chmod(0o444)
        for src in (entry,cur/'stages_r5.py',HERE/'stages.py',HERE/'packet_lane.py',receipt,
                    AREA/'rro-fix-a/mt7996e.ko',AREA/'rro-fix-a/module.json',
                    AREA/'tail-c/proof/result.json',*extra):
            pin=sha(src);pins[str(src.relative_to(ROOT))]=pin
            if not (files/pin).exists():(files/pin).write_bytes(src.read_bytes());(files/pin).chmod(0o444)
        for target,src in overrides.items():
            pin=sha(src);pins[str(target.relative_to(ROOT))]=pin
            if not (files/pin).exists():(files/pin).write_bytes(src.read_bytes());(files/pin).chmod(0o444)
        (out/'cohort.json').write_text(json.dumps(cohort)+'\n')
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
    s=prev.old.S;logical=s/'openwrt-upgrade-20261202';pair=new_pair or s/'dec03-r38728-cold-probe/pair-main-a/logical'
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
    if current=='r7':
        result=proof/'trial-01/status.json'
        need(result.is_file() and json.loads(result.read_bytes())['status']==0,
             'TX7 hardware/packet child did not pass: '+str(out/'run.log'))


def submit(out,number,profile):
    if (out/'budget.json').exists():need(number==1 and profile=='packet-scan','Single measured-scan trial only')
    need(1<=number<=12,'Trial outside range');d=out/'trials'/f'{number:02d}';d.mkdir()
    selected=profile_dir(out);stage={R7DIR:R7DIR/'stages_r7.py',R6DIR:R6DIR/'stages_r6.py',
                                    R5DIR:R5DIR/'stages_r5.py',None:HERE/'stages.py'}[selected]
    for name,src in [('stages.py',stage),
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
            if selected==R7DIR and name=='packet_lane.py':src=R7DIR/'packet_driver.py'
            p=d/name;p.write_bytes(src.read_bytes());p.chmod(0o444);extra[name]=sha(p)
    (d/'profile.json').write_text(json.dumps(dict(profile=profile,extra=extra),sort_keys=True)+'\n')
    if selected==R7DIR:seal_suite(out,number,1)
    pins={name:sha(d/name) for name in ('stages.py','radio.o','layout.json','profile.json')}
    tmp=d.with_suffix('.part');tmp.write_text(json.dumps(pins,sort_keys=True)+'\n');tmp.rename(d.with_suffix('.json'))
    print('Published local trial',number,profile,pins['stages.py'])


def seal_suite(out,number,case):
    need(profile_dir(out)==R7DIR and number==1 and isinstance(case,int) and 1<=case<=16,'Invalid packet suite')
    d=out/'trials'/f'{number:02d}'/f'packet-suite-{case:02d}';d.mkdir();pins={}
    for n in ('irq_window.py','probe.py','burst.py'):
        b=(R7DIR/n).read_bytes();(d/n).write_bytes(b);(d/n).chmod(0o444);pins[n]=sha(d/n)
    tmp=d.with_suffix('.part');tmp.write_text(json.dumps(pins,sort_keys=True)+'\n');tmp.rename(d.with_suffix('.json'))


def retry(out,number,case,guard=False):
    selected=profile_dir(out)
    need(1<=number<=12 and 2<=case<=(16 if selected in (R6DIR,R7DIR) else 8),'Invalid packet retry')
    d=out/'trials'/f'{number:02d}';need(json.loads((d/'profile.json').read_bytes())['profile'] in ('packet','packet-scan'),'Not a packet trial')
    src=d/f'packet-{case:02d}.py'
    current=(out/'cohort.json').is_file()
    need(not current or not guard,'Use the whole r5 module in the current run')
    if selected==R7DIR:
        seal_suite(out,number,case);data=(R7DIR/'packet_driver.py').read_bytes()
        token=b'REVISION = 1\n';need(data.count(token)==1,'Missing suite revision')
        data=data.replace(token,f'REVISION = {case}\n'.encode())
    else:data=((selected/'probe.py') if current else HERE/'packet_lane.py').read_bytes()
    if guard:
        token=b'R5_TRIAL = False\n';need(data.count(token)==1,'Missing r5 inspection switch')
        data=data.replace(token,b'R5_TRIAL = True\n')
    with src.open('xb') as f:f.write(data)
    src.chmod(0o444);m=src.with_suffix('.part')
    with m.open('x') as f:f.write(json.dumps(sha(src))+'\n')
    m.rename(src.with_suffix('.json'))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=('run','submit','seal','retry','finish'));p.add_argument('label')
    p.add_argument('--case',type=int)
    p.add_argument('--single-extended',action='store_true')
    p.add_argument('--tx6p3',action='store_true',help='Select the full r5 radio and current source lock')
    p.add_argument('--tx6p4',action='store_true',help='Select the full r6 radio and its source lock')
    p.add_argument('--tx7',action='store_true',help='Use the source-locked TX7 loader output and complete r7 modules')
    p.add_argument('--check-r5',action='store_true')
    p.add_argument('--number',type=int);p.add_argument('--profile',choices=('queues','start','traffic','packet','packet-scan'),default='start');a=p.parse_args()
    need(re.fullmatch('[a-z][a-z0-9-]{0,16}',a.label) and AREA.resolve()==AREA,'Invalid destination')
    os.umask(0o077);out=AREA/a.label
    need(not a.single_extended or a.action=='run','The budget is selected only at launch')
    need(not a.check_r5 or a.action=='retry','The r5 comparison is an independently pinned hardware branch')
    choices=sum((a.tx6p3,a.tx6p4,a.tx7))
    need(choices<=1 and (not choices or a.action=='run' and a.single_extended),
         'Select one cohort for one extended launch')
    if a.action=='run':launch(out,a.single_extended,'r7' if a.tx7 else 'r6' if a.tx6p4 else a.tx6p3)
    elif a.action=='submit':submit(out,a.number,a.profile)
    elif a.action=='seal':
        need(a.case==1,'Later revisions use retry');seal_suite(out,a.number,a.case)
    elif a.action=='retry':retry(out,a.number,a.case,a.check_r5)
    else:(out/'trials/finish').touch(exist_ok=False)

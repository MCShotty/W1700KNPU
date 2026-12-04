"""Observe the live selected Linux/NPU owner through hardware setup. Do not run a packet or start workers."""
from contextlib import ExitStack
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from unittest.mock import patch
from ingress_inputs import HERE,ROOT,CK,parent,get,sha,need

JOINT=CK/'2026-12-04-tx7-joint-irq';sys.path.insert(0,str(JOINT))
import cohort7
import stages_r7
c=cohort7.c;I=cohort7.i;BASE=I['AREA']/'joint7-b';TRIAL=BASE/'trials/01'
CELLS={'primary0':0x2aa8,'primary1':0x1f48,'staging0':0x45a0,'staging1':0x4594,'stats0':0x1f04,
       'stats1':0x1f18,'stats_other':0x1f08,'indication_ring':0x2aa0,'special_address_table':0x458c,
       'indication_ack':0x4610,'indication_regs':0x2a9c,'recycle_list':0x4634,'descriptor_pool':0x2ce4,
       'source_pool':0x396c,'host_rx0_cache':0x4710,'host_rx1_cache':0x470c}

def sample(rv):return {k:int.from_bytes(rv.mem_read(0x3e900000+off,4),'little') for k,off in CELLS.items()}


def inner():
    cg=Path('/sys/fs/cgroup')/Path('/proc/self/cgroup').read_text().strip().split('::',1)[1].lstrip('/')
    need(os.statvfs('/').f_flag&os.ST_RDONLY and int((cg/'memory.max').read_text())<=384<<20 and
         (cg/'memory.swap.max').read_text().strip()=='0','Bounded read-only service required')
    proof=BASE/'proof';baseline=get(proof/'trial-01/wire.json')
    need(len(baseline)==339 and [r[0] for r in baseline]==list(range(1,340)),'Unknown owner transcript')
    original=c._dma.Peer.wire;changes=[];results={};prev=None;observed=[]
    def record(self,serial,request):
        nonlocal prev
        before=sample(self.h.cpu)
        if prev is None:results['after_reset']=before
        elif prev!=before:changes.append(dict(where='between',before_serial=serial,changed={k:[prev[k],v] for k,v in before.items() if prev[k]!=v}))
        need(serial==len(observed)+1 and baseline[serial-1][:2]==[serial,request.hex()],'Different request at '+str(serial))
        reply=original(self,serial,request);after=sample(self.h.cpu)
        row=[serial,request.hex(),reply[0],reply[1].hex()]
        need(row==baseline[serial-1],'Different actual reply at '+str(serial))
        observed.append(row)
        if after!=before:changes.append(dict(where='wire',serial=serial,request=request.hex(),flags=reply[0],
                            changed={k:[before[k],v] for k,v in after.items() if before[k]!=v}))
        if serial in (301,312,314,337,338,339):
            print('POINT '+json.dumps(dict(serial=serial,observed=after,changes=changes,
                  wire_prefix=sha256(json.dumps(observed,separators=(',',':')).encode()).hexdigest(),
                  callback_returned=True,physical=False),sort_keys=True),flush=True)
        prev=after;return reply
    class Start(stages_r7.Start):
        def branches(self):
            self.rro('r7-start')
            need(self.wire.pos==339,'Wrong hardware message count: '+str(self.wire.pos))
            for label,a,b in (('wire',self.wire.rows,get(proof/'trial-01/wire.json')),
                              *[(n,get(self.out/(n+'.json')),get(proof/'trial-01'/(n+'.json'))) for n in ('hardware','handoff')]):
                need(a==b,'New owner differs in '+label)
            results['after_339']=sample(self.rv);results['wire339']=sha(proof/'trial-01/wire.json')
            results['handoff']=get(self.out/'handoff.json')['bases']
            results['parked']=c.g.j.words(self.rv,c.g.j.STATE+20,8);results['drain']=c.g.j.words(self.rv,c.g.j.STATE+52,13)
            results['admission']=self.mem.get32(0x3e906104)
            need(results['parked']==[1]*8 and not any(results['drain']) and results['admission']==0,'Parked state changed')
    def after(h,w,wire,out):
        need(wire.pos==301 and wire.rows==get(proof/'wire.json') and get(out/'result.json')==get(proof/'result.json'),
             'Different selected 301-command constructor')
        results['after_301']=sample(wire.peer.h.cpu);dest=out/'hardware';dest.mkdir()
        driver=Start(h,w,wire,dest,TRIAL)
        need(driver.fast.extended and driver.fast.math,'Missing verified extended observer and INODE progress checks')
        driver.run()
        need('after_339' in results,'Incomplete selected hardware setup')
    with tempfile.TemporaryDirectory(dir='/tmp') as d,ExitStack() as st:
        d=Path(d);out=d/'proof';out.mkdir()
        budget=get(BASE/'budget.json')
        need((budget['profile'],budget['seconds'],budget['cpu_percent'],budget['swap'],budget['trials'])==
             ('packet-scan',3600,100,0,1),'Changed verified observer budget')
        shutil.copyfile(BASE/'budget.json',d/'budget.json')
        so=BASE/'publication.so';ref=I['AREA']/'hold-a/publication.so'
        need(sha(so)==sha(ref) and len(so.read_bytes())<262144,'Unbound publication observer')
        shutil.copyfile(so,d/'publication.so')
        for obj,name,val in ((c.st,'selected',cohort7.selected),(c._dma,'PAIR',I['PAIR']),(c._dma,'MANIFEST',cohort7.pin['pair']),
                             (c._dma,'published',cohort7.published),(c._dma.Peer,'wire',record)):
            st.enter_context(patch.object(obj,name,val))
        cohort7.r5.live.run(out,after)
    return dict(pin=I['identity'](),changes=changes,**results,hardware=False,wire_table_offsets=CELLS,
                prior_joint=sha(JOINT/'JOINT.json'),constructor=sha(proof/'result.json'),observer=sha(so),
                budget=sha(BASE/'budget.json'),matched_replies=len(observed))


def run():
    paths=':'.join(str(ROOT/x) for x in ('tools','tests','tests/npu','.local/npu-reset/python-lib'))
    cmd=['systemd-run','--user','--wait','--pipe','--collect','-p','Nice=19','-p','CPUQuota=100%','-p','MemoryMax=384M',
         '-p','MemorySwapMax=0','-p','RuntimeMaxSec=3600','--working-directory='+str(ROOT),
         'taskset','-c','1','bwrap','--unshare-user','--unshare-pid','--unshare-net','--unshare-uts','--unshare-ipc',
         '--die-with-parent','--ro-bind','/','/','--dev','/dev','--proc','/proc','--size',str(120<<20),'--tmpfs','/tmp',
         '--ro-bind',I['RAW'],I['LOGICAL'],'--ro-bind',parent.cold.ORIG,ROOT/'.local/npu-quiescence/firmware','--chdir',ROOT,
         '/usr/bin/env','-i','HOME=/tmp','LC_ALL=C','PATH=/usr/local/bin:/usr/bin:/bin','PYTHONPATH='+paths,
         'NPU_EMULATION_TIMEOUT_US=120000000','/usr/bin/python3','-B',Path(__file__).resolve(),'--inner']
    rows=[]
    logs=ROOT/'.local/maintenance-disk-20261204/tx7-rx-ingress-api'
    logdir=Path(tempfile.mkdtemp(prefix='owner-extended-',dir=logs));log=logdir/'run.log'
    print('Read-only owner capture: '+str(logdir),flush=True)
    with log.open('x') as stream,subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,bufsize=1) as proc:
        for line in proc.stdout:
            stream.write(line);stream.flush()
            if line.startswith('POINT '):
                p=json.loads(line[6:]);dst=logdir/('through-'+str(p['serial'])+'.json')
                with dst.open('x') as f:json.dump(p,f,sort_keys=True,indent=2);f.write('\n')
                print('Matched current owner through message '+str(p['serial']),flush=True)
            elif line.startswith('RESULT '):rows.append(json.loads(line[7:]))
            else:print(line.rstrip(),flush=True)
        need(proc.wait()==0 and len(rows)==1,'Live owner capture did not finish')
    return rows[0]


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--inner',action='store_true');ap.add_argument('--write',action='store_true');args=ap.parse_args()
    if args.inner:print('RESULT '+json.dumps(inner(),sort_keys=True),flush=True)
    else:
        data=run();p=HERE/'OWNER.json';s=json.dumps(data,indent=2,sort_keys=True)+'\n'
        if args.write:p.write_text(s)
        else:need(p.read_bytes()==s.encode(),'Owner replay differs')
        print(json.dumps(data['after_339']))

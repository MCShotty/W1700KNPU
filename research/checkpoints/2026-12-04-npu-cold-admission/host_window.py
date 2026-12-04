"""Follow the selected ARM queue programming to its existing RV storage model on one owner."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import subprocess
from unittest.mock import patch

from capture_gate import HERE,STAGE,stage,owner,need,get,sha,symbols,sample,MMIO
from ingress_inputs import ROOT,parent
c=owner.c;REG_BASE=0x30d000;SOC=0x1e900000


class Boundary(Exception):
    """Stop before the separate hardware-start caller, never manufacture its return."""


def inner():
    fields,_=symbols();peerlist=[];serials=[];events=[];snap={};pcrows=[];ref=owner.BASE/'proof'
    peer=owner.c._dma.Peer;wire_orig=peer.wire;world_orig=c.World.external;start=owner.stages_r7.Start;call_orig=start.call
    def wire(self,serial,request):
        if not peerlist:peerlist.append(self)
        need(self is peerlist[0] and len(serials)+1==serial,'Changed native wire owner')
        out=wire_orig(self,serial,request);serials.append([serial,request.hex(),out[0],out[1].hex()])
        return out
    def service(self,name,v):
        if name not in ('regmap_write','regmap_read') or v[1]-REG_BASE not in MMIO:return world_orig(self,name,v)
        a,b,k=v[:3];rv=SOC+b;h=self.host;u=self.u;pc=u.reg_read(c.l.A[30])-4;prior=len(self.regs)
        device=[];connected=self.peer is not None
        def capture(orig,op):
            def f(addr,*args):
                out=orig(addr,*args)
                if addr==rv:device.append([op,addr,args[0] if op=='write' else out])
                return out
            return f
        with ExitStack() as st:
            if connected:
                mem=self.peer.h
                for key,op in (('put32','write'),('get32','read')):
                    st.enter_context(patch.object(mem,key,capture(getattr(mem,key),op)))
            result=world_orig(self,name,v)
        need(result and len(self.regs)==prior+1 and self.regs[-1][:2]==(name,b),'Not the original adapter regmap service')
        value=self.regs[-1][2];op=name.removeprefix('regmap_')
        need(device==([[op,rv,value]] if connected else []) and (not connected or self.peer is peerlist[0] if peerlist else True),
             'Register forwarding on different memory owner')
        events.append(dict(op=op,offset=b-REG_BASE,value=value,width=4,arm_return=pc+4,caller=h.where(pc),
                           stage=h.stage_name,after_wire=len(serials),to_device=bool(device)))
        return result
    def call(self,phase,*args,**kw):
        if phase not in ('band1','band2','hardware'):return call_orig(self,phase,*args,**kw)
        def record(label):
            w=self.w;h=self.h;rv=self.rv
            need(self.wire.pos==len(serials)==301 and self.mem is self.wire.peer.h and self.mem.cpu is rv and
                 self.wire.peer is peerlist[0],'Not the reset-born owner at 301')
            # w.values contains only modeled writes sent by the normal World.external handler, not BAR shadow values.
            sampled,_=sample(rv,fields)
            snap[label]=dict(offsets={hex(b-REG_BASE):value for b,value in w.values.items() if b-REG_BASE in MMIO},
                gate=sampled,normal_queue_count=len(w.rows),events=len(events),wire=301,host_stage=h.stage_name)
        record(phase+'.before')
        if phase=='hardware':
            data=get(self.out/'queues.json')
            need(data==get(ref/'trial-01/queues.json') and self.wire.rows==serials==get(ref/'wire.json') and
                 get(self.out.parent/'result.json')==get(ref/'result.json'),'Different actual constructed owner or band queues')
            for q in self.w.rows:
                if q.get('name') in ('tx0','tx1','npu0','npu1') or 'npu' in str(q.get('name','')).lower():
                    pcrows.append({key:q.get(key) for key in ('name','q','n','dma','stride','desc','bar','rc')})
            raise Boundary
        out=call_orig(self,phase,*args,**kw);record(phase+'.after');return out
    try:
        with patch.object(peer,'wire',wire),patch.object(c.World,'external',service),patch.object(start,'call',call):
            owner.inner()
    except Boundary:pass
    need(list(snap)==['band1.before','band1.after','band2.before','band2.after','hardware.before'] and
         len(serials)==301 and events,'No programming captured before hardware-start boundary')
    return dict(schema='selected-host-adapter-programming/v1',source_lock=owner.I['LOCK'],code=owner.cohort7.pin['code'],
                radio=owner.cohort7.pin['radio'],core=owner.cohort7.pin['core'],constructor=sha(ref/'result.json'),
                wire301=sha(ref/'wire.json'),queues=sha(ref/'trial-01/queues.json'),snapshots=snap,host_rows=pcrows,
                events=events,hardware_started=False,observer_mmio_reads=False,observer_mmio_writes=False,physical=False)


def run():
    paths=':'.join(str(ROOT/p) for p in ('tools','tests','tests/npu','.local/npu-reset/python-lib'))
    cmd=['systemd-run','--user','--wait','--pipe','--collect','-p','Nice=19','-p','CPUQuota=100%','-p','MemoryMax=384M',
         '-p','MemorySwapMax=0','-p','RuntimeMaxSec=2100','--working-directory='+str(ROOT),'taskset','-c','3','bwrap',
         '--unshare-user','--unshare-pid','--unshare-uts','--unshare-net','--unshare-ipc','--die-with-parent',
         '--ro-bind','/','/','--dev','/dev','--proc','/proc','--size',str(120<<20),'--tmpfs','/tmp',
         '--ro-bind',owner.I['RAW'],owner.I['LOGICAL'],'--ro-bind',parent.cold.ORIG,ROOT/'.local/npu-quiescence/firmware',
         '--chdir',ROOT,'/usr/bin/env','-i','HOME=/tmp','LC_ALL=C','PATH=/usr/local/bin:/usr/bin:/bin',
         'PYTHONPATH='+paths,'NPU_EMULATION_TIMEOUT_US=120000000','/usr/bin/python3','-B',Path(__file__).resolve(),'--inner']
    result=subprocess.run(cmd,capture_output=True,text=True,timeout=2140)
    if result.returncode:
        last=[x for x in result.stdout.splitlines() if not x.startswith('POINT ')][-4:]
        raise ValueError('\n'.join(last)+'\n'+result.stderr[-3500:])
    proof,=[json.loads(row[7:]) for row in result.stdout.splitlines() if row.startswith('RESULT ')]
    return proof


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--inner',action='store_true');p.add_argument('--write',action='store_true');a=p.parse_args()
    if a.inner:print('RESULT '+json.dumps(inner(),sort_keys=True),flush=True)
    else:
        r=run();blob=json.dumps(r,indent=2,sort_keys=True)+'\n';f=HERE/'HOST_WINDOW.json'
        if a.write:f.write_text(blob)
        else:need(blob.encode()==f.read_bytes(),'Different Linux ring programming')
        print(len(r['events']),'adapter services;',r['snapshots']['hardware.before']['offsets'])

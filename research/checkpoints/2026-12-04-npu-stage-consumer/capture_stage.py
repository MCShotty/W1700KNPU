"""Read the selected common owner's slow-RX cells without releasing harts or supplying packets."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest.mock import patch

HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2];INGRESS=HERE.with_name('2026-12-04-rx-staging-ingress')
sys.path.insert(0,str(INGRESS))
import capture_owner as owner
from ingress_inputs import get,sha,need,parent

CELLS={'start':(0x3e904708,4),'mode':(0x3e9046f8,1),'service':(0x3e9046f0,4),
       'feature':(0x3e90472c,1),'budget':(0x3e9021f0,2),'fifo':(0x3e904594,4),
       'producer':(0x3e902ac4,2),'consumer':(0x3e902a7a,2),'stats':(0x3e901f18,4),
       'admission':(0x3e906104,4)}
POINTS=(1,301,312,314,337,338,339)
OFFSETS=(0x88,0x98,0x9c,0xa0,0xa4,0xa8,0xac,0xb0,0xb4,0xb8,0xbc,0xc0)


def sample(rv):
    fields={k:int.from_bytes(rv.mem_read(a,n),'little') for k,(a,n) in CELLS.items()}
    fifo=fields['fifo'];stats=fields['stats'];image=None;counters=None
    if 0x3e800000<=fifo<=0x3e8c0000-12*128:
        raw=bytes(rv.mem_read(fifo,12*128))
        image=dict(sha256=sha256(raw).hexdigest(),owned=sum(raw[i+8]&1 for i in range(0,len(raw),12)),
                   first=raw[:12].hex(),last=raw[-12:].hex())
    if 0x3e800000<=stats<=0x3e8c0000-0xc4:
        counters={hex(x):int.from_bytes(rv.mem_read(stats+x,4),'little') for x in OFFSETS}
    return dict(cells=fields,fifo=image,counters=counters)


def inner():
    peer=owner.c._dma.Peer;original=peer.wire;expect=get(owner.BASE/'proof/trial-01/wire.json')
    changes=[];points={};previous=None;refs=[];matched=0
    def watch(self,serial,request):
        nonlocal previous,matched
        before=sample(self.h.cpu)
        if not refs:refs.append(self.h.cpu)
        need(self.h.cpu is refs[0] and serial==matched+1 and expect[serial-1][:2]==[serial,request.hex()],'Different owner request')
        if previous is not None and previous!=before:changes.append(dict(before_serial=serial,observed=before))
        out=original(self,serial,request);after=sample(self.h.cpu)
        need([serial,request.hex(),out[0],out[1].hex()]==expect[serial-1],'Different native reply')
        matched+=1
        if before!=after:changes.append(dict(serial=serial,observed=after))
        if serial in POINTS:
            points[str(serial)]=dict(before=before,after=after)
            print('OBSERVED '+str(serial),flush=True)
        previous=after
        return out
    with patch.object(peer,'wire',watch):result=owner.inner()
    need(result==get(INGRESS/'OWNER.json') and matched==339 and owner.sample(refs[0])==result['after_339'],
         'New selected common owner did not match the existing full capture')
    return dict(source_lock=result['pin']['lock'],wire_sha256=result['wire339'],owner_sha256=sha(INGRESS/'OWNER.json'),
        matched_replies=matched,layout=CELLS,changes=changes,points=points,terminal=sample(refs[0]),
        parked=result['parked'],drain=result['drain'],admission=result['admission'],experimental=False,hardware=False)


def run():
    paths=':'.join(str(ROOT/p) for p in ('tools','tests','tests/npu','.local/npu-reset/python-lib'))
    cmd=['systemd-run','--user','--wait','--pipe','--collect','-p','Nice=19','-p','CPUQuota=100%','-p','MemoryMax=384M',
         '-p','MemorySwapMax=0','-p','RuntimeMaxSec=3600','--working-directory='+str(ROOT),'taskset','-c','1','bwrap',
         '--unshare-user','--unshare-pid','--unshare-uts','--unshare-net','--unshare-ipc','--die-with-parent',
         '--ro-bind','/','/','--dev','/dev','--proc','/proc','--size',str(120<<20),'--tmpfs','/tmp',
         '--ro-bind',owner.I['RAW'],owner.I['LOGICAL'],'--ro-bind',parent.cold.ORIG,ROOT/'.local/npu-quiescence/firmware',
         '--chdir',ROOT,'/usr/bin/env','-i','HOME=/tmp','LC_ALL=C','PATH=/usr/local/bin:/usr/bin:/bin',
         'PYTHONPATH='+paths,'NPU_EMULATION_TIMEOUT_US=120000000','/usr/bin/python3','-B',Path(__file__).resolve(),'--inner']
    base=ROOT/'.local/maintenance-disk-20261204/tx7-rx-ingress-api'
    log=Path(tempfile.mkdtemp(dir=base,prefix='stage-owner-'))/'run.log';rows=[]
    print('Selected owner log: '+str(log),flush=True)
    with log.open('x') as fd,subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True) as proc:
        for line in proc.stdout:
            fd.write(line);fd.flush()
            if line.startswith('RESULT '):rows.append(json.loads(line[7:]))
            elif line.startswith('OBSERVED ') or not line.startswith('POINT '):print(line.rstrip(),flush=True)
        need(proc.wait()==0 and len(rows)==1,'Owner replay did not finish; see '+str(log))
    return rows[0]


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--inner',action='store_true');ap.add_argument('--write',action='store_true');opts=ap.parse_args()
    if opts.inner:print('RESULT '+json.dumps(inner(),sort_keys=True))
    else:
        out=run();raw=json.dumps(out,indent=2,sort_keys=True)+'\n';p=HERE/'OWNER_STAGE.json'
        if opts.write:p.write_text(raw)
        else:need(p.read_bytes()==raw.encode(),'Selected stage-owner replay differs')
        print(out['matched_replies'],out['terminal'])

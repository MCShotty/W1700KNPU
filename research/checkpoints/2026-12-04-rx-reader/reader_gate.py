"""Observe hart 6 from the real reader cold reset through the selected startup gate without releasing it."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch

HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2];CK=HERE.parent
INGRESS=CK/'2026-12-04-rx-staging-ingress';DELIVERY=CK/'2026-12-04-rx-delivery'
sys.path.insert(0,str(HERE/'workers/09-reader-reset'))
import reader_boot as boot


def inner():
    from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE
    from unicorn.riscv_const import UC_RISCV_REG_PC
    from emulation_layout import STATE
    from reader_build import get,sha,parent,SITE,ENTRY
    state={};original=boot.observers
    def watch(*args,**kw):
        h,paths=original(*args,**kw);worker=h.worker
        def trace(hart):
            if hart!=6:return worker(hart)
            code=get(parent.i['RAW']/'manifest.json');targets={}
            for row in code['hooks']:
                if row['symbol'] in ('gate_core6_startup','gate_core6_outer','gate_core6_retry'):
                    addr=row['site'];to=row['target'];raw=bytes(h.cpu.mem_read(addr,4))
                    boot.need(raw==parent.image.jal(addr,to) and raw.hex()==row['after'],'Gate detour changed')
                    targets[row['symbol']]=dict(site=addr,target=to,hook=raw.hex(),
                                               target_prefix=bytes(h.cpu.mem_read(to,12)).hex())
            boot.need(len(targets)==3,'Missing selected gate')
            poll=h.rv.symbols['npu_barrier_poll'];state_addr=STATE
            parked=state_addr+20+hart*4
            cells=(0x3e9046f0,0x3e9046ec,0x3e906104,state_addr,parked)
            def values():return [h.get32(a) for a in cells]
            labels={0x8400cd1a:'poller-entry',0x8400cd8e:'reader-call',SITE:'reader-entry',ENTRY:'reader-body',poll:'barrier-poll'}
            for n,x in targets.items():labels[x['site']]=n;labels[x['target']]=n+'-body'
            pcs=[];access=[];hooks=[]
            def step(vm,pc,size,_):pcs.append([labels[pc],pc,size,values()])
            def mem(vm,op,a,z,v,_):access.append(['write' if op==UC_MEM_WRITE else 'read',vm.reg_read(UC_RISCV_REG_PC),a,z,
                                                  v&0xffffffff if op==UC_MEM_WRITE else int.from_bytes(vm.mem_read(a,z),'little')])
            before=values()
            try:
                for pc in labels:hooks.append(h.cpu.hook_add(UC_HOOK_CODE,step,begin=pc,end=pc))
                for a in cells:hooks.append(h.cpu.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,mem,begin=a,end=a+3))
                result=worker(hart)
            finally:
                for v in hooks:h.cpu.hook_del(v)
            after=values();names=[v[0] for v in pcs]
            boot.need(names[:3]==['poller-entry','gate_core6_startup','gate_core6_startup-body'] and
                      'barrier-poll' in names and set(names)<=set(names[:3]+['barrier-poll']) and
                      before[-1]==0 and after[-1]==after[-2]==1 and after[2]==0 and
                      result['parked']==1 and result['pc']==hex(poll) and not any(
                      x[0]=='write' and x[2] in cells[:3] for x in access),'Unexpected checked worker gate progression')
            state.update(hart=hart,cells=list(cells),before=before,after=after,sites=targets,pcs=pcs,access=access,
                         worker=result,stopped_pc=poll,reader_calls=names.count('reader-call'))
            return result
        h.worker=trace
        return h,paths
    with patch.object(boot,'observers',watch):result=boot.inner(ROOT)
    boot.need(result==boot.json.loads((HERE/'READER_BOOT.json').read_bytes()) and state,'Cold reset comparison differs')
    return dict(scope='fresh reader candidate cold reset; checked startup gate, not subsequent live hardware setup',
                boot_sha256=sha(HERE/'READER_BOOT.json'),**state,physical=False,ready_forced=False,admission=0)


def run():
    paths=[HERE,INGRESS,DELIVERY,ROOT/'tools',ROOT/'tests',ROOT/'tests/npu',ROOT/'.local/npu-reset/python-lib']
    cmd=['systemd-run','--user','--wait','--pipe','--collect','-p','Nice=19','-p','CPUQuota=100%','-p','MemoryMax=384M',
         '-p','MemorySwapMax=0','-p','RuntimeMaxSec=1050','--working-directory='+str(ROOT),'taskset','-c','2','bwrap',
         '--unshare-user','--unshare-pid','--unshare-net','--unshare-uts','--unshare-ipc',
         '--die-with-parent','--ro-bind','/','/','--dev','/dev','--proc','/proc','--size',str(112<<20),
         '--tmpfs','/tmp','--chdir',ROOT,'/usr/bin/env','-i','HOME=/tmp','LC_ALL=C','PATH=/usr/local/bin:/usr/bin:/bin',
         'PYTHONPATH='+os.pathsep.join(map(str,paths)),'NPU_EMULATION_TIMEOUT_US=120000000','/usr/bin/python3','-B',Path(__file__).resolve(),'--inner']
    p=subprocess.run(cmd,capture_output=True,text=True,timeout=1080)
    boot.need(p.returncode==0,'Reader gate replay failed: '+p.stderr[-3200:])
    rows=[json.loads(line[7:]) for line in p.stdout.splitlines() if line.startswith('RESULT ')]
    boot.need(len(rows)==1,'Incomplete gate replay');return rows[0]


if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('--inner',action='store_true');a.add_argument('--write',action='store_true');opts=a.parse_args()
    if opts.inner:print('RESULT '+json.dumps(inner(),sort_keys=True))
    else:
        data=run();raw=json.dumps(data,sort_keys=True,indent=2)+'\n';p=HERE/'HART6.json'
        if opts.write:p.write_text(raw)
        else:boot.need(raw.encode()==p.read_bytes(),'Hart 6 trace differs')
        print(hex(data['stopped_pc']),data['reader_calls'],'reader calls; admission',data['admission'])

"""Run selected sample/same/valid leaves only. Never call gate, publish, READY, release, or start."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
from struct import pack,unpack
import sys
from unicorn import Uc,UC_ARCH_RISCV,UC_MODE_RISCV32,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_READ,UC_PROT_READ,UC_PROT_WRITE,UC_PROT_EXEC
from unicorn import riscv_const as rv
from cold_build import HERE,image,need,get,sha,ROOT
from cold_views import inputs
from capture_gate import symbols

sys.path.insert(0,str(HERE/'workers/04-ring-window'))
from ring_oracle import geometry
REG=0x1ec0d000;OFF=(0xa0,0xb0,0x180,0x190,0xa4,0xb4)
DATA=image.SRAM;SCR=0x44100000;STACK=0x44110000;STOP=0x44200000
R=[getattr(rv,f'UC_RISCV_REG_X{i}') for i in range(32)]
RO=UC_PROT_READ;RW=RO|UC_PROT_WRITE;RX=RO|UC_PROT_EXEC


def execute(view,name,words):
    fields,pc=symbols();code,live=view;plan=live[0x6300:0x6330];mail=unpack('<12I',plan)[-2:]
    cold=get(HERE/'COLD_BOOT.json')['cases']['candidate']['first_reset_proof_boundary']['adoption']['adopted_boot_plan']
    need(cold['matches'] and sha256(plan).hexdigest()==cold['sha256'] and cold['address']==fields['bootstrap']+32,
         'Synthetic leaf must use the exact boot-adopted plan')
    g=Uc(UC_ARCH_RISCV,UC_MODE_RISCV32)
    g.mem_map(image.CODE,(len(code)+4095)&~4095,RX);g.mem_write(image.CODE,code)
    g.mem_map(DATA,32768,RW);g.mem_write(DATA,live);g.mem_write(cold['address'],plan);g.mem_protect(DATA,32768,RO)
    g.mem_map(SCR,4096,RW);g.mem_map(STACK,8192,RW);g.mem_map(STOP,4096,RX);g.mem_map(REG,4096,RW)
    for off,word in zip(OFF,words,strict=True):g.mem_write(REG+off,pack('<I',word))
    g.mem_protect(REG,4096,RO);reads=[];writes=[];fences=[];active=''
    def rd(a):return int.from_bytes(g.mem_read(a,4),'little')
    def mem(vm,op,addr,z,val,_):
        if REG<=addr<REG+4096:
            need(active=='sample' and z==4 and op==UC_MEM_READ,'Unexpected synthetic register access');reads.append(addr-REG)
        elif SCR<=addr<SCR+4096 and op!=UC_MEM_READ:
            need(active=='sample' and z==4,'Unexpected leaf scratch write');writes.append([addr-SCR,val&0xffffffff])
    def step(vm,addr,z,_):
        need(addr not in (pc['publish'],pc['w1700k_cold_ring_gate'],pc['npu_barrier_release'],pc['npu_barrier_arm'],0x8400e38a),
             'Unexpected state-changing control path')
        if z==4 and rd(addr)==0x0ff0000f:fences.append(addr)
    for a in (REG,SCR):g.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,mem,begin=a,end=a+4095)
    g.hook_add(UC_HOOK_CODE,step)
    def call(label,a,b=0):
        nonlocal active
        active=label;sp=STACK+0x1f80
        for i in range(1,32):g.reg_write(R[i],0x56000000+i)
        g.reg_write(R[1],STOP);g.reg_write(R[2],sp);g.reg_write(R[3],DATA+0x13a8);g.reg_write(R[10],a);g.reg_write(R[11],b)
        saved=[g.reg_read(R[x]) for x in (2,3,4,8,9,*range(18,28))]
        g.emu_start(pc[label],STOP,count=2500)
        need(g.reg_read(rv.UC_RISCV_REG_PC)==STOP and saved==[g.reg_read(R[x]) for x in (2,3,4,8,9,*range(18,28))],
             'Leaf failed to return with a preserved frame: '+label)
        return g.reg_read(R[10])
    call('sample',SCR);call('sample',SCR+32)
    need(reads==list(OFF)*2 and [rd(SCR+4*i) for i in range(6)]==list(words) and
         [rd(SCR+32+4*i) for i in range(6)]==list(words) and len(fences)==2,'Did not retire two actual samples')
    same=call('same',SCR,SCR+32);valid=call('valid',SCR);oracle=geometry(mail,words)
    need(same==1 and valid==int(oracle['code']=='ok'),name+': native/oracle disagreement')
    g.mem_write(SCR+32+20,pack('<I',words[5]^1));different=call('same',SCR,SCR+32)
    need(different==0 and len(writes)==12,'Changed sample was treated as stable')
    return dict(words=words,mailbox=mail,geometry=oracle['code'],native_valid=valid,same=same,changed_same=different,
                register_reads=reads,sample_stores=writes,fences=fences)


def run(cache,host=None):
    rr=get(HERE/'RETAIL_RINGS.json');regs={v['offset']:v['value'] for r in rr['slices'].values() for v in r['trace']}
    stock=tuple(regs[k] for k in OFF);normal=(*stock[:5],512)
    cases={'observed-retail-slices':stock,'retail-only-tx1-count-changed':normal,
           'rings-overlap':(normal[0],normal[0],*normal[2:]),'mailbox-overlap':(0x83000000,*normal[1:]),
           'unaligned-tx1':(normal[0],normal[1]+4,*normal[2:]),'out-of-pool':(*normal[:3],0x84000000,*normal[4:]),
           'missing-base':(0,*normal[1:]),'last-rx-fits':(*normal[:3],0x83ffd000,*normal[4:]),
           'last-rx-overflows':(*normal[:3],0x83ffe000,*normal[4:])}
    if host is not None:
        reg=get(host)['snapshots']['hardware.before']['offsets']
        if all(hex(n) in reg for n in OFF):cases['observed-r7-host-writes']=tuple(reg[hex(n)] for n in OFF)
    v=inputs(cache);rows={}
    for name,words in cases.items():
        baseline,candidate=[execute(pair,name,words) for pair in v]
        need(baseline==candidate,'Different selected/candidate ring leaves');rows[name]=baseline
    return dict(cold_pair=sha(HERE/'COLD_PAIR.json'),retail=sha(HERE/'RETAIL_RINGS.json'),host_window=sha(host) if host else None,
                active_gate_executed=False,physical=False,trials=rows)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--cache');p.add_argument('--host',type=Path);p.add_argument('--write',action='store_true')
    a=p.parse_args();d=run(a.cache,a.host);t=json.dumps(d,sort_keys=True,indent=2)+'\n';out=HERE/'GEOMETRY.json'
    if a.write:out.write_text(t)
    else:need(out.read_bytes()==t.encode(),'Different ring leaf evidence')
    print({k:r['geometry'] for k,r in d['trials'].items()})

"""Run both genuine 16-bit miss loops without an instruction-count fast-forward."""
import argparse
import json
from pathlib import Path
import struct
import sys
from time import monotonic
from unicorn import Uc,UC_ARCH_RISCV,UC_MODE_RISCV32,UC_HOOK_CODE,UC_PROT_READ,UC_PROT_WRITE,UC_PROT_EXEC
from unicorn import riscv_const as r

from stage_build import HERE,SITE,ENTRY,get,need,sha,digest
from stage_views import inputs
sys.path.insert(0,str(HERE/'workers/06-gather-rollover'))
import gather_rollover as stock

PROBE=0x84054bce;COMPARE=0x84054c40
R=[getattr(r,'UC_RISCV_REG_X'+str(i)) for i in range(32)]


def source(pair,case):
    code,data=pair;meta=get(HERE/'STAGE_PAIR.json')['build'];budget,limit,end=stock.CASES[case]
    need((digest(code),meta['entry'])==(meta['code'],ENTRY) and code[PROBE-stock.CODE:PROBE-stock.CODE+4]==bytes.fromhex('03468500')
         and code[COMPARE-stock.CODE:COMPARE-stock.CODE+4]==bytes.fromhex('e3f495f7'),'Unrecognized comparison')
    # The prior instruction is c.mv a0,s0, not part of the loaded comparison operands.
    need(code[COMPARE-stock.CODE-6:COMPARE-stock.CODE-2]==bytes.fromhex('83550c1f'),'Not a halfword budget load')
    u=Uc(UC_ARCH_RISCV,UC_MODE_RISCV32);ro=UC_PROT_READ;rw=ro|UC_PROT_WRITE
    u.mem_map(stock.CODE,(len(code)+4095)&~4095,ro|UC_PROT_EXEC);u.mem_write(stock.CODE,code)
    u.mem_map(stock.DATA,65536,rw);u.mem_write(stock.DATA,data)
    for a in (stock.FIFO,stock.STATS,stock.STACK):u.mem_map(a,4096,rw)
    put=lambda a,v,z:u.mem_write(a,v.to_bytes(z,'little'))
    rd=lambda a,z:int.from_bytes(u.mem_read(a,z),'little')
    for a,v,z in ((stock.FIFO_PTR,stock.FIFO,4),(stock.STAT_PTR,stock.STATS,4),(stock.CURSOR,127,2),(stock.BUDGET,budget,2)):
        put(a,v,z)
    put(stock.FIFO+127*12+8,0x45,1);put(stock.FIFO+8,0x4a,1)
    u.mem_protect(stock.DATA,65536,ro);u.mem_protect(stock.FIFO,4096,ro)
    u.reg_write(R[2],stock.SP);u.reg_write(R[3],stock.DATA+0x13a8)
    start_flags=(rd(stock.DATA+0x4708,4),rd(stock.DATA+0x46f8,1),rd(stock.DATA+0x46f0,4))
    marks={};delays=0;posted=False;cut=None
    def compare(vm,pc,size,_):
        nonlocal delays
        delays+=1;v=vm.reg_read(R[25]);cap=vm.reg_read(R[11])
        need(v==(delays&65535) and cap==budget and rd(stock.STATS+0x9c,4)==delays+1 and vm.reg_read(R[8])==1,
             'Different compiled gather operands or progress')
        if delays in (1,limit-1,limit,65535,65536):marks[str(delays)]=dict(miss=v,budget=cap,backedge=False)
    def probe(vm,pc,size,_):
        nonlocal posted,cut
        if vm.reg_read(R[10])!=stock.FIFO:return
        if str(delays) in marks:marks[str(delays)]['backedge']=True
        if delays==limit and not posted:
            need(rd(stock.FIFO+8,1)==0x4a and rd(stock.CURSOR,2)==127 and rd(stock.STATS+0xb8,4)==0,'Premature progress')
            cut=dict(counter=delays&65535,owner=0,cursor=127,next_load=PROBE)
            if end=='held':vm.emu_stop()
            else:
                need(end=='post','Timeout case incorrectly continued')
                # An external producer changes only the owner at the observed next probe.
                put(stock.FIFO+8,0x4b,1);posted=True
    u.hook_add(UC_HOOK_CODE,compare,begin=COMPARE,end=COMPARE)
    u.hook_add(UC_HOOK_CODE,probe,begin=PROBE,end=PROBE)
    retire=meta['symbols']['rxs_retire'];u.emu_start(SITE,retire,timeout=180000000)
    pc=u.reg_read(r.UC_RISCV_REG_PC);need(delays==limit and pc==(PROBE if end=='held' else retire),
                                            f'No complete native {case} observation: {delays} at {pc:#x}')
    batch=None
    if end!='held':
        batch=list(struct.unpack('<HHBB',u.mem_read(u.reg_read(R[10]),6)))
        need(batch==[127,2 if posted else 1,int(posted),1] and rd(stock.STATS+0xb8,4)==int(not posted),
             'Wrong batch at actual disposition entry')
    need(rd(stock.CURSOR,2)==127 and start_flags==(rd(stock.DATA+0x4708,4),rd(stock.DATA+0x46f8,1),rd(stock.DATA+0x46f0,4)),
         'Gate or consumer changed before disposition')
    return dict(case=case,budget=budget,completed_delays=delays,marks=marks,held=cut,posted=posted,retire_batch=batch,stop=pc)


def run(cache=None):
    v=inputs(cache);rows={}
    for case in ('held','late','timeout','edge','full'):
        a=stock.verify_native(v[0][0],case=case);print(case,'selected',a['completed_delays'],flush=True)
        b=source(v[2],case);need(a['completed_delays']==b['completed_delays'],'Different native delay count')
        for k in b['marks']:
            m=a['samples'][k];q=b['marks'][k]
            need((m['a0'],m['budget'],m['backedge'])==(q['miss'],q['budget'],q['backedge']),'Different rollover decision')
        rows[case]=dict(native=a,consumer=b);print(case,'consumer',b['completed_delays'],flush=True)
    return dict(pair=sha(HERE/'STAGE_PAIR.json'),cases=rows,delay_iterations=10000,
                counter_seeded=False,delay_skipped=False,physical=False)


if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('--write',action='store_true');a.add_argument('--views');args=a.parse_args()
    result=run(args.views);s=json.dumps(result,indent=2,sort_keys=True)+'\n';p=HERE/'ROLLOVER.json'
    if args.write:p.write_text(s)
    else:need(s.encode()==p.read_bytes(),'Native rollover differs')

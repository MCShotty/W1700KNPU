"""Alternate two native RV32 hart contexts in one address space without synthesizing FIFO records."""
import argparse
import json
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn.riscv_const import UC_RISCV_REG_MSTATUS
from stage_build import HERE,READER,SITE,ENTRY,reader,get,sha,need,digest
from stage_views import inputs
from stage_guest import Consumer,prime,iterate,SP,IDS,flags,r
from stage_trace import Trace,compact,same

PRODUCER_SP=r.STACK+0x2000


def prepare_tickets(d,counts):
    u=d.u
    need(sum(counts)==d.n and all(0<=c<=5 for c in counts),'Invalid vector')
    first=0xffd;blocks=[];j=0
    for k,n in enumerate(counts):
        ticket=(first+k)&4095;addr=r.ADDRESS+8*(ticket&1023);b=r.BANK+128*(k+1)
        r.put(u,addr,b);r.put(u,addr+4,((ticket>>10)<<24)|(n<<4));r.put(u,b+0x7c,0);r.put(u,b+0x78,0)
        for i in range(n):
            rd=b+24*i;r.put(u,rd+4,(d.split[j]<<16)|(int(j==d.n-1)<<30))
            r.put(u,rd+12,0);r.put(u,rd+16,IDS[j],2);j+=1
        if n:blocks.append(k+1)
    r.put(u,d.rxd,(first<<16)|0x400);r.put(u,d.rxd+4,(d.gen<<29)|len(counts))
    return blocks


def run_one(images,head,n,marker,cuts,budget):
    d=Consumer(*images);d.prepare(head,n,marker);u=d.u;counts=(2,0,0,1,1,n-4)
    credits=prepare_tickets(d,counts);empty=d.snapshot();initial=d.snapshot_empty_stage()
    r.put(u,r.DATA+0x21f0,budget,2);r.put(u,r.STAGE_OUT,d.stage_head,2)
    need(initial==[b'\xff'*4+bytes(5)+b'\xa5'*3]*n and not d.io and not d.returned,'Nonempty start')
    for i in range(1,32):u.reg_write(r.R[i],0x62000000+i)
    u.reg_write(r.R[1],r.STOP);u.reg_write(r.R[2],PRODUCER_SP);u.reg_write(r.R[3],d.gp)
    u.reg_write(UC_RISCV_REG_MSTATUS,8);u.mem_write(PRODUCER_SP-0x300,b'\x5a'*0x380)
    trace=Trace(d);hooks=[];timeline=[];pending=None;paused=False;wanted=None;return_to=None
    def stack_write(vm,op,a,z,v,_):
        nonlocal pending
        if d.phase!='staging' or wanted is None or len(d.delays15)!=wanted or v!=5000 or z!=4:return
        pc=vm.reg_read(r.PC)
        if d.is_stage:
            lo=d.stage_symbols['rxs_delay'];assert lo<=pc<lo+12
        else:need(pc==0x8400e5d0,'Not the real native gather countdown')
        pending=(a,v)
    def observe(vm,pc,z,_):
        nonlocal pending,paused,return_to
        if d.phase=='indication':
            if pc==r.ENQUEUE:return_to=vm.reg_read(r.R[1])
            elif pc==return_to:
                need(vm.reg_read(r.R[10])==0,'Producer source was not accepted')
                return_to=None
                if len(d.abi_inputs)==wanted:paused=True;vm.emu_stop()
        elif d.phase=='staging' and pending:
            a,v=pending;need(r.rd(vm,a)==v,'Gather delay store did not retire')
            pending=None;paused=True;vm.emu_stop()
    hooks.append(u.hook_add(UC_HOOK_MEM_WRITE,stack_write,begin=SP-1024,end=SP+0x80))
    hooks.append(u.hook_add(UC_HOOK_CODE,observe))
    pctx=cctx=None
    def producer(to):
        nonlocal pctx,wanted,paused
        wanted=to;paused=False;d.phase='indication';d.hart=0
        if pctx:u.context_restore(pctx);start=u.reg_read(r.PC)
        else:start=reader.SITE
        u.emu_start(start,r.STOP,count=300000)
        pc=u.reg_read(r.PC)
        need((to is not None and paused and len(d.abi_inputs)==to or
              to is None and pc==r.STOP and u.reg_read(r.R[10])==0 and u.reg_read(r.R[2])==PRODUCER_SP),
             'Incomplete producer context')
        pctx=u.context_save()
    def consumer(to):
        nonlocal cctx,wanted,paused
        wanted=to;paused=False;d.phase='staging';d.hart=3
        if cctx:u.context_restore(cctx);start=u.reg_read(r.PC)
        else:prime(d);start=SITE
        u.emu_start(start,r.LOOP,count=450000)
        need(paused if to else u.reg_read(r.PC)==r.LOOP and u.reg_read(r.R[2])==SP,'Incomplete consumer context')
        cctx=u.context_save()
    try:
        for miss,cut in enumerate(cuts,1):
            producer(cut);posted=d.snapshot_empty_stage()
            need([bool(s[8]&1) for s in posted]==[i<cut for i in range(n)] and r.rd(u,r.STAGE_IN,2)==(d.stage_head+cut)%128,
                 'Actual enqueue prefix differs')
            consumer(miss)
            need(d.snapshot_empty_stage()==posted and not d.returned and not d.calls15 and not d.copies.launches and
                 d.snapshot()==empty and r.rd(u,r.STAGE_OUT,2)==d.stage_head,'Partial gather transferred ownership')
            timeline.append(dict(prefix=cut,cumulative_delays=miss,remaining_ticks=5000,stage=[v.hex() for v in posted],
                                 read_cursor=r.rd(u,r.STAGE_OUT,2),write_cursor=r.rd(u,r.STAGE_IN,2)))
        producer(None);consumer(None)
    finally:
        for h in hooks:u.hook_del(h)
        trace.close()
    # On timeout the final delay does not re-probe a slot even when the producer has already filled it.
    complete=len(cuts)<=budget;returned=n if complete else cuts[-1];summary=compact(d,trace)
    need(d.abi_inputs==[[IDS[j],1800,0,0,1,flags(n,j),d.split[j]] for j in range(n)] and
         d.reader_hits==([reader.SITE,reader.ENTRY] if d.is_reader else [reader.SITE]) and
         [row[2] for row in d.recycles]==credits and d.delays15==[10000]*len(cuts) and
         d.returned==list(IDS[:returned]) and len(d.copies.completed)==(n if complete else 0) and
         summary['stage']==(d.stage_head+returned)%128 and summary['producer']==(d.stage_head+n)%128 and
         summary['stats']['0xb8']==int(not complete) and (not complete or d.held==empty),
         'Incorrect shared-context gather outcome')
    need([bool(x[8]&1) for x in d.snapshot_empty_stage()]==[i>=returned for i in range(n)],'Wrong retained suffix')
    for j in range(n):
        data=bytes(u.mem_read(d.hosts[j],4096));part=d.parts[j] if complete else b''
        need(data==part+b'\xa5'*(4096-len(part)),'Wrong published page or guard')
    return trace.rows,dict(**summary,timeline=timeline,complete=complete,credits=credits)


CASES=(('first-late',37,5,0,(2,),1),('two-late',511,7,1,(1,4),2),
       ('completed-producer-timeout',511,7,1,(2,),0),('cumulative-timeout',37,5,0,(1,3),1))


def run(cache=None):
    views=inputs(cache);rows=[]
    for name,head,n,mark,cuts,budget in CASES:
        out=[run_one(v,head,n,mark,cuts,budget) for v in views];same(name,out)
        rows.append(dict(name=name,n=n,head=head,budget=budget,observed=out[0][1]))
        print(name,rows[-1]['observed']['accesses'],rows[-1]['observed']['complete'],flush=True)
    return dict(pair=sha(HERE/'STAGE_PAIR.json'),trials=rows,same_memory=True,physical=False,forced_ready=False)


if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('--views');a.add_argument('--write',action='store_true');args=a.parse_args()
    res=run(args.views);raw=json.dumps(res,sort_keys=True,indent=2)+'\n';p=HERE/'COOPERATIVE.json'
    if args.write:p.write_text(raw)
    else:need(raw.encode()==p.read_bytes(),'Interleaved replay differs')

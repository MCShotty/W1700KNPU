"""Read the hardware-visible staging projection and compare actual retirements to a separate oracle."""
import argparse
import json
import struct
import sys
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ

from stage_build import HERE,SITE,ENTRY,END,get,sha,need,digest
from stage_guest import Consumer,indicate,iterate,SP,r,IDS
from stage_trace import frozen
from stage_views import inputs
sys.path.insert(0,str(HERE/'workers/04-gather-oracle'))
import gather_oracle as q

CASES=(
    # flags override only in explicitly synthetic FIFO controls; None runs the real reader.
    ('unowned-head',2,(0,),0,0,0,'empty'),('first-nonlast-limit',2,(5,),0,0,0,'nonlast-limit'),
    ('prefix-nonlast-limit',3,(0x65,0x49),0,1,0,'nonlast-limit'),
    ('bad-last-ordinal',2,(0x45,0x47),1,1,0,'bad-last'),
    ('bad-last-count',2,(0x65,0x6f),0,1,0,'bad-last'),
    ('bad-last-both',2,(0x85,0x8b),1,1,0,'bad-last'),
    ('gap-no-retry',2,(0x45,0),0,2,0,'timeout'),
    ('gap-one-retry',2,(0x45,0),1,3,0,'timeout'),
    ('native-pair',2,None,0,1,2,'valid'),('native-five',5,None,1,4,5,'valid'),
    ('native-seven',7,None,2,6,7,'valid'),
)
COUNTERS={0x88,0x98,0x9c,0xa0,0xa4,0xa8,0xac,0xb0,0xb4,0xb8,0xbc,0xc0}


def trial(image,case,head):
    name,n,flags,budget,reads,success,status=case;d=Consumer(*image);d.prepare(head,n,1);u=d.u
    if flags is None:indicate(d)
    else:
        for j,v in enumerate(flags):
            i=d.sidx[j];base=r.STAGE+12*i
            u.mem_write(base,struct.pack('<IHHB3s',IDS[j],1800,d.split[j],v,b'\x13\xb4\x7e'))
    st=d.tables[1]
    for k in COUNTERS:r.put(u,st+k,0xfffffffe)
    r.put(u,r.DATA+0x21f0,budget,2)
    def words():return tuple(r.rd(u,st+4*i) for i in range(q.STAT_WORDS))
    def fifo():return bytes(u.mem_read(r.STAGE,1536))
    inp=q.Scenario(d.stage_head,fifo(),words(),budgets=(budget,)*reads,returns=(0,)*success)
    actual=[];gather_stats=[];pending_store=None;holding=None;timer=None;delay_write=None;h=[];completed=retired=delay_count=0
    def instage(pc):return ENTRY<=pc<d.stage_end if d.is_stage else SITE<=pc<END
    def ingather(pc):
        if d.is_stage:return d.stage_symbols['rxs_gather']<=pc<d.stage_symbols['rxs_gather']+get_sizes['rxs_gather']
        return pc in (0x8400e536,0x8400e5bc,0x8400e55c,0x8400e560,0x8400e564)
    get_sizes=get(HERE/'STAGE_PAIR.json')['build']['sizes']
    def mem(vm,op,a,z,v,_):
        nonlocal pending_store,delay_write
        pc=vm.reg_read(r.PC)
        if r.STACK<=a<r.STACK+32768:
            target=d.stage_symbols['rxs_delay']+4 if d.is_stage else (0x8400e5d0 if timer and timer[0]==10000 else 0x8400e78e)
            if op!=UC_MEM_READ and timer and pc==target:
                need(z==4 and v==timer[1]-1 and delay_write is None,'Countdown skipped/reordered')
                delay_write=(a,v)
            return
        if not instage(pc):return
        reading=op==UC_MEM_READ
        # Keep every stats-pointer and counter transaction in order, including malformed last records.
        if a==r.PTR[1] or a-st in COUNTERS:
            gather_stats.append((reading,'pointer' if a==r.PTR[1] else a-st,z,r.rd(vm,a,z) if reading else v&0xffffffff))
        if a==r.STAGE_OUT:region,off='cursor',0
        elif a==r.DATA+0x21f0:region,off='budget',0
        elif a-st in COUNTERS:region,off='stats',a-st
        elif r.STAGE<=a<r.STAGE+1536 and (not reading or ingather(pc) and (a-r.STAGE)%12==8):
            region,off='fifo',a-r.STAGE
        else:return
        val=r.rd(vm,a,z) if reading else v&((1<<(8*z))-1)
        row=('r' if reading else 'w',region,off,z,val)
        if reading:actual.append(row)
        else:
            need(pending_store is None,'Unconfirmed stage store')
            pending_store=(a,row)
    def step(vm,pc,z,_):
        nonlocal pending_store,holding,timer,delay_write,completed,retired,delay_count
        if pending_store:
            a,row=pending_store
            need(r.rd(vm,a,row[3])==row[-1],'FIFO/telemetry write did not retire');actual.append(row);pending_store=None
        if delay_write:
            a,v=delay_write;need(r.rd(vm,a)==v,'Unretired countdown store')
            timer[1]=v;delay_write=None
            if v==0:actual.append(('delay-end',timer[0]));timer=None
        if len(d.delays15)>delay_count and timer is None:
            ticks=d.delays15[-1];delay_count+=1;actual.append(('delay-begin',ticks));timer=[ticks,ticks]
        if pc==r.SITE:
            actual.append(('call',(d.stage_head+retired)%128,d.attempts15-1))
        if completed<len(d.calls15) and d.calls15[completed]['return'] is not None:
            actual.append(('rc',(d.stage_head+retired)%128,d.attempts15-1,d.calls15[completed]['return']));completed+=1
        if holding and holding[0]==pc:
            _,ident,cursor,count,sem0=holding;base=r.rd(vm,d.gp+0x7e0)
            need(r.rd(vm,base+2*cursor,2)==ident and r.rd(vm,d.gp+0x7d8,2)==(cursor+1)%16384 and
                 r.rd(vm,d.gp+0x7e4)==(count+1)&0xffffffff and
                 d.sem[sem0:]==[['request',3,24],['grant',3,24],['release',3,24]],'No completed native source credit')
            actual.append(('credit',ident));holding=None;retired+=1
        if pc==r.FREE:
            ident=vm.reg_read(r.R[10]);need(holding is None,'Overlapping source return');actual.append(('free',ident))
            holding=(vm.reg_read(r.R[1]),ident,r.rd(vm,d.gp+0x7d8,2),r.rd(vm,d.gp+0x7e4),len(d.sem))
    for a,z in ((r.DATA,65536),(r.STAGE,1536),(st,4096),(r.STACK,32768)):
        h.append(u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,mem,begin=a,end=a+z-1))
    h.append(u.hook_add(UC_HOOK_CODE,step))
    try:iterate(d)
    finally:
        for hook in h:u.hook_del(hook)
    need(not any((pending_store,holding,timer,delay_write)),'Incomplete observer')
    actual.append(('return',));obs=q.Trace(tuple(actual),fifo(),words(),r.rd(u,r.STAGE_OUT,2))
    verdict=q.validate(inp,obs);need(verdict.status==status,'Wrong shape result')
    return dict(status=status,accepted=verdict.batch.accepted,commit=verdict.batch.commit,cursor=obs.cursor,
                credits=d.returned,scheduler=[x['return'] for x in d.calls15],delays=d.delays15,
                trace=digest(frozen(actual)),events=len(actual),stage=digest(fifo()),
                stats_access_sha256=digest(frozen(gather_stats)),stats_pointer_reads=sum(x[1]=='pointer' for x in gather_stats),
                counters={hex(k):r.rd(u,st+k) for k in sorted(COUNTERS)})


def run(cache=None):
    views=inputs(cache);rows=[]
    for c in CASES:
        for head in (37,511):
            out=[trial(v,c,head) for v in views];need(out[0]==out[1]==out[2],c[0]+' cohort mismatch')
            rows.append(dict(name=c[0],host_head=head,**out[0]))
        print(c[0],out[0]['status'],flush=True)
    return dict(pair=sha(HERE/'STAGE_PAIR.json'),trials=rows,hardware=False)


if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('--views');a.add_argument('--write',action='store_true');options=a.parse_args()
    doc=run(options.views);s=json.dumps(doc,sort_keys=True,indent=2)+'\n';p=HERE/'SHAPES.json'
    if options.write:p.write_text(s)
    else:need(p.read_bytes()==s.encode(),'Shape oracle replay differs')

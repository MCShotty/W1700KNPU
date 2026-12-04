"""Observe the same native multi-ticket call on each loader output, with no software packet prefill."""
import argparse
from collections import Counter
from dataclasses import dataclass
import json
from pathlib import Path
import struct
import sys
from tempfile import TemporaryDirectory

from unicorn import UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ
from reader_build import HERE,WORK,INGRESS,SITE,ENTRY,published,digest,get,need,sha
from reader_guest import Reader,IDS,oracle,r,FENCE,FORMAT
from many_fifo import SIZES
from many_linux import Host

ALL_IDS=(*IDS,23,9,14,11,8,3,16,22,28)
STATION=0x45300000
@dataclass(frozen=True)
class Case:
    name:str
    tickets:tuple
    packets:tuple
    selector:int=0x400
    first:int=0xffd
    head:int=511
    marker:int=1
    delayed:bool=False
    busy:int=-1
    no_credit_stats:bool=False
    phase_miss:bool=False

CASES=(
    Case('five-link-on-exact-end',(5,),(5,)),
    Case('full-then-tail',(6,),(6,),first=0x3ff),
    Case('seventh-part-over-six-tickets',(2,0,-1,3,1,1),(7,)),
    Case('fourth-partial-before-residual',(1,1,1,2,1),(6,),selector=0x35,head=37),
    Case('fourth-exact-no-residual',(0,2,0,5),(7,),first=0x3fe),
    Case('two-packets-share-one-block',(4,3),(5,2),first=0x7ff),
    Case('ten-record-exact-end',(10,),(5,5),first=0x400),
    Case('delayed-block-once',(0,0,0,6),(6,),delayed=True),
    Case('collect-then-stage-busy',(2,1,4),(7,),busy=2),
    Case('oversize-drop-and-next-packet',(4,5,0,2),(9,2)),
    Case('null-credit-telemetry',(5,0,2),(7,),no_credit_stats=True),
    Case('stale-address-between-parts',(2,-1,0,3),(5,),selector=0x2b),
    Case('zero-ticket-primary',(),()),
    Case('only-rejected-and-empty',(-1,0),()),
    Case('incoming-phase-miss',(5,),(5,),phase_miss=True),
)


def frozen(value):return json.dumps(value,sort_keys=True,separators=(',',':')).encode()

def fixture(images,c):
    d=Reader(*images);total=sum(max(0,i) for i in c.tickets)
    need(total==sum(c.packets)<=len(ALL_IDS),'Invalid ticket schedule')
    n=c.packets[0] if len(c.packets)==1 and c.packets[0] in SIZES else 2
    d.prepare(c.head,n,c.marker);u=d.u
    lengths=(SIZES[n] if total==n and c.packets==(n,) else tuple(96+7*j for j in range(total)))
    u.mem_write(r.BANK,bytes(4096));station=c.selector!=0x400
    if station:
        u.mem_map(STATION,65536,r.RW);r.put(u,r.DATA+0x1fdc+4*(c.selector>>3),STATION)
    base=STATION if station else r.ADDRESS
    r.put(u,d.rxd,(c.first<<16)|c.selector);r.put(u,d.rxd+4,(((d.gen+int(c.phase_miss))&7)<<29)|len(c.tickets))
    if c.no_credit_stats:r.put(u,r.DATA+0x1f08,0)
    credit=r.rd(u,r.DATA+0x1f08)
    if credit:r.put(u,credit+0x40,0xfffffffd)
    if c.busy>=0:r.put(u,r.STAGE+12*((d.stage_head+c.busy)%128)+8,1,1)
    ends=set();end=0
    for size in c.packets:end+=size;ends.add(end)
    block_index=1;j=0;entries=[]
    for ordinal,k in enumerate(c.tickets):
        t=(c.first+ordinal)&4095;ix=t&1023
        if station:ix|=(c.selector&7)<<10
        addr=base+8*ix;blocks=[r.BANK+128*(block_index+b) for b in range((max(0,k)+4)//5)]
        block_index+=len(blocks);need(block_index<32,'Fixture block capacity')
        r.put(u,addr,blocks[0] if blocks else 0)
        r.put(u,addr+4,(((t>>10)+int(k<0))%4<<24)|(max(0,k)<<4))
        for m,b in enumerate(blocks):
            r.put(u,b+0x7c,0x80000000 if c.delayed and m==0 else 0)
            r.put(u,b+0x78,blocks[m+1] if m+1<len(blocks) else 0)
            for local in range(min(5,k-5*m)):
                a=b+24*local;ident=ALL_IDS[j];length=lengths[j]
                r.put(u,a+4,(length<<16)|(int(j+1 in ends)<<30));r.put(u,a+12,0);r.put(u,a+16,ident,2)
                r.put(u,r.POOL+2048*ident,0x00140006+j);j+=1
        entries.append(dict(ticket=t,addr=addr,count=k,blocks=blocks))
    return d,entries,credit,lengths


def observe(images,c,host=None):
    d,entries,credit,lengths=fixture(images,c);u=d.u;empty=d.snapshot();ext=[];focus=[];pending=[];pc_log=[]
    links={r.BANK+128*k+0x78 for k in range(32)};delays={b+124 for e in entries for b in e['blocks']}
    watched={e['addr']+7 for e in entries}
    owns=lambda a: (r.DATA<=a<r.DATA+65536 or r.STATIC<=a<r.STATIC+0xc0000 or r.STATS<=a<r.STATS+12288 or
            any(b<=a<b+n for b,n in ((r.BANK,4096),(r.BANK_NC,4096),(r.POOL,65536),(r.RECYCLE,16384),
            (r.IND,12288),(r.ADDRESS,8192),(STATION,65536),(r.PORT,4096),(r.FREE_IDS,32768))))
    def mem(vm,op,a,z,v,_):
        if d.phase!='indication' or not owns(a):return
        reading=op==UC_MEM_READ;val=r.rd(vm,a,z) if reading else v&((1<<(8*z))-1)
        row=['r' if reading else 'w',a,z,val];ext.append(row)
        if (reading and (a in links or a in delays)) or (not reading and (a in watched or
              a in (r.IND_IDX,r.IND_GEN,r.DATA+0x1f40,r.PORT,r.PORT+0x108) or
              r.RECYCLE<=a<r.RECYCLE+16384 or credit and a==credit+0x40)):
            focus.append(row)
        if not reading:
            pending.append((a,z,val))
    def step(vm,pc,z,_):
        if pending:
            for a,size,v in pending:need(r.rd(vm,a,size)==v,'Write did not retire before next instruction')
            pending.clear()
        if d.phase=='indication' and pc in (r.ENQUEUE,r.FREE):pc_log.append([pc,vm.reg_read(r.R[10])])
    hooks=[u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,mem),u.hook_add(r.UC_HOOK_CODE,step)]
    d.phase='indication';d.hart=0;d.events=[]
    try:rc=d.call(SITE,count=500000)
    finally:
        for hook in hooks:u.hook_del(hook)
    need(not pending and rc==int(c.phase_miss) and d.reader_hits==([SITE,ENTRY] if d.is_reader else [SITE]),
         'Wrong call/return or unsettled store')
    active=not c.phase_miss
    def w(a,z,v):return ['w',a,z,v]
    def read(a,z,v):return ['r',a,z,v]
    expect=[];idx=8191;stats=0xfffffffd
    def post(raw):
        nonlocal idx,stats
        expect.append(w(r.RECYCLE+2*idx,2,(raw-r.BANK)>>7));idx=(idx+1)%8192
        expect.append(w(r.DATA+0x1f40,2,idx))
        if credit:stats=(stats+1)&0xffffffff;expect.append(w(credit+0x40,4,stats))
    if active:
        if d.in_head==1535:expect.append(w(r.IND_GEN,1,0))
        for j,e in enumerate(entries):
            tail=None
            for bi,block in enumerate(e['blocks']):
                expect.append(read(block+124,4,0x80000000 if c.delayed and bi==0 else 0))
                if e['count']-bi*5>=5:
                    post(block);expect.append(read(block+120,4,e['blocks'][bi+1] if bi+1<len(e['blocks']) else 0))
                else:tail=block
            expect.append(w(e['addr']+7,1,255))
            if (j+1)%4==0:expect.append(w(r.PORT,4,e['ticket']<<16|c.selector))
            if tail is not None:post(tail)
        if len(entries)%4:expect.append(w(r.PORT,4,entries[-1]['ticket']<<16|c.selector))
        expect.extend((w(r.IND_IDX,4,(d.in_head+1)%1536),w(r.PORT+0x108,4,d.in_head)))
    need(focus==expect,f'{c.name}: block credit, link, invalidation or radio-ack order: {focus} vs {expect}')
    wanted=[];releases=[];pos=0
    for count in c.packets if active else ():
        ids=ALL_IDS[pos:pos+count];parts=lengths[pos:pos+count]
        if count>7:releases.extend(ids)
        else:
            for j,(ident,size) in enumerate(zip(ids,parts,strict=True)):
                bits=2 if count==1 else (count<<5)|((j+1)<<2)|(int(j+1==count)<<1)
                wanted.append([ident,sum(parts),0,0,1,bits,size])
                if 0<=c.busy<=len(wanted)-1:releases.append(ident)
        pos+=count
    need(d.abi_inputs==wanted and d.returned==releases and d.diagnostics==([FORMAT] if any(v>7 for v in c.packets) and active else []),
         f'{c.name}: source ownership or diagnostic differs: {d.abi_inputs}, {d.returned}, {d.diagnostics}')
    live=None
    # Optional for credit telemetry, this same cell supplies the writer's
    # required pre-copy counters. A null-telemetry fixture ends at the reader.
    if host is not None and active and c.busy<0 and not c.no_credit_stats and len(c.packets)==1 and c.packets[0] in SIZES:
        n=c.packets[0];d.phase='staging';d.hart=3
        d.call(r.BLOCK,end=r.LOOP,regs={9:0x3fffffff,19:0x40000000,20:r.DATA+0x4594,23:0x2000,24:r.DATA+0x396c,26:r.PTR[1]})
        need(d.returned==list(ALL_IDS[:n]) and d.held==empty,'Wrong downstream source returns')
        for j in range(n):d.verify_part(j)
        final=oracle.check_publications(n,c.marker,empty,d.shots)
        live=host.rx(c.head,n,c.marker,final,n)['traversal']['sha256']
        need(live==digest(oracle.expected_wire(n,c.marker)[32:]),'Native kernel readback differs')
    return dict(rc=rc,events=ext,focus=focus,enqueue=wanted,release=releases,cache=d.cache_ops,diagnostic=d.diagnostics,
                calls=pc_log,source_rows=entries,head=d.in_head,credit_stats=credit,linux=live)


def run():
    with TemporaryDirectory(dir='/dev/shm') as t:
        temp=Path(t);b=temp/'pair';h=temp/'host';b.mkdir();h.mkdir()
        cohorts,pin=published(b);need(pin==get(HERE/'READER_PAIR.json'),'Reader loader replay differs')
        host=Host(h);rows=[]
        for case in CASES:
            runs=[observe(c,case,host) for c in cohorts]
            for key in runs[0]:
                if key=='events':continue
                need(runs[0][key]==runs[1][key]==runs[2][key],f'{case.name}: {key} differs across images')
            for i in (1,2):
                a=runs[0]['events'];b=runs[i]['events']
                if a!=b:
                    k=next((j for j,(x,y) in enumerate(zip(a,b)) if x!=y),min(len(a),len(b)))
                    raise ValueError(f'{case.name} cohort {i} external access {k}: {a[k:k+4]} vs {b[k:k+4]}')
            ref=runs[0];events=ref.pop('events');rows.append(dict(case=case.name,**ref,accesses=len(events),
                    access_sha256=digest(frozen(events))))
            print(case.name,len(events),ref['linux'],flush=True)
    return dict(trials=rows,pair=sha(HERE/'READER_PAIR.json'),all_three_equal=True,physical=False,irq_injected=False)


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--write',action='store_true');args=ap.parse_args()
    result=run();raw=json.dumps(result,indent=2,sort_keys=True)+'\n';p=HERE/'TICKETS.json'
    if args.write:p.write_text(raw)
    else:need(p.read_bytes()==raw.encode(),'Ticket replay differs')

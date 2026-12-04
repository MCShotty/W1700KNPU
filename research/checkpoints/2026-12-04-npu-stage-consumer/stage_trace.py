"""Compare externally visible accesses of the stage slice, independent of its instruction addresses."""
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ,UC_PROT_WRITE
from stage_guest import r,SITE,ENTRY,END,need
from stage_build import digest
import json


def frozen(x):return json.dumps(x,sort_keys=True,separators=(',',':')).encode()


class Trace:
    def __init__(self,d):
        self.d=d;self.rows=[];self.pending=[];self.hooks=[];self.free=[];self.results=0
        u=d.u
        for a,b,perm in u.mem_regions():
            if perm&UC_PROT_WRITE and not (r.STACK<=a<r.STACK+0x8000):
                self.hooks.append(u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,self.mem,begin=a,end=b))
        self.hooks.append(u.hook_add(UC_HOOK_CODE,self.step))

    def mem(self,u,op,a,n,v,_):
        d=self.d
        if d.phase!='staging':return
        pc=u.reg_read(r.PC)
        if not (ENTRY<=pc<d.stage_end if d.is_stage else SITE<=pc<END):return
        # Leaf helpers and the original idle tail are not stage-owned MMIO.
        if op==UC_MEM_READ:self.rows.append(['r',a,n,r.rd(u,a,n)])
        else:self.pending.append([a,n,v&((1<<(8*n))-1)])

    def step(self,u,pc,n,_):
        if self.d.phase!='staging':return
        for a,z,v in self.pending:
            need(r.rd(u,a,z)==v,'Stage write did not retire');self.rows.append(['w',a,z,v])
        self.pending.clear()
        d=self.d
        if pc==r.SITE:self.rows.append(['schedule',d.calls15[-1]['args']])
        if self.results<len(d.calls15) and d.calls15[self.results]['return'] is not None:
            self.rows.append(['returned',d.calls15[self.results]['return']]);self.results+=1
        if pc==r.FREE:
            ident=u.reg_read(r.R[10]);self.rows.append(['free',ident])
            self.free.append(dict(id=ident,cons=r.rd(u,r.STAGE_OUT,2),producer=r.rd(u,r.STAGE_IN,2),
                  host=r.rd(u,r.MMIO+0x188),copies=len(d.copies.completed),record=d.snapshot_empty_stage()[len(self.free)].hex()))

    def close(self):
        need(not self.pending,'Unconfirmed store at observation end')
        for h in self.hooks:self.d.u.hook_del(h)


def compact(d,trace):
    u=d.u;stats=d.tables[1];lengths=d.split
    return dict(accesses=len(trace.rows),trace_sha256=digest(frozen(trace.rows)),free=trace.free,
              scheduler=[{k:c[k] for k in ('phase','args','return')} for c in d.calls15],
              stage=r.rd(u,r.STAGE_OUT,2),producer=r.rd(u,r.STAGE_IN,2),delay=d.delays15,sem=d.sem,
              stage_records=[s.hex() for s in d.snapshot_empty_stage()],
              copies=d.copies.completed,free_ids=d.returned,pulses=[v for _,rw,o,v in d.io if rw=='w' and o==0x188],
              stats={hex(k):r.rd(u,stats+k) for k in (0x88,0x98,0x9c,0xa0,0xa4,0xa8,0xac,0xb0,0xb4,0xb8,0xbc,0xc0)},
              pages=[digest(bytes(u.mem_read(a,4096))) for a in d.hosts],
              slots=[bytes(u.mem_read(r.RINGS[0]+24*i,24)).hex() for i in d.slidx])


def same(name,results):
    a=results[0]
    for j,b in enumerate(results[1:],1):
        if a[0]!=b[0]:
            i=next((i for i,(x,y) in enumerate(zip(a[0],b[0])) if x!=y),min(len(a[0]),len(b[0])))
            raise ValueError(f'{name} cohort {j} stage event {i}: {a[0][i:i+5]} vs {b[0][i:i+5]}')
        for key in a[1]:need(a[1][key]==b[1][key],f'{name} cohort {j}: {key} differs')

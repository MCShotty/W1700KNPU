"""Independently compare the two overlapping C projections with a returned original RV32 indication."""
import argparse
import ctypes as C
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from many_fifo import HERE, IDS, Many, r
from ingress_inputs import selected, need, sha, digest
from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ

FRONT=HERE/'workers/03-indication-ingress'
AGG=HERE/'workers/04-radio-assembly'
sys.path.insert(0,str(FRONT))
import test_rv32_indication as front

U32,U16,U8,V=C.c_uint32,C.c_uint16,C.c_uint8,C.c_void_p
class Frag(C.Structure):
    _fields_=[('id',U16),('length',U16)]
class State(C.Structure):
    _fields_=[('word',U32),('total',U32),('count',C.c_uint),('discard',C.c_uint),('slots',Frag*7)]
class Config(C.Structure):
    _fields_=[('source',U32),('recycle',U32),('gate',U8)]
class Tail(C.Structure):
    _fields_=[('raw',U32),('token',U16)]
F=C.CFUNCTYPE
CB=[F(U32,V,U32),F(U16,V,U32),F(None,V,U32,U32),F(None,V,U32),F(U32,V,*([U32]*7)),
    F(None,V,U16),F(None,V,U32,U16),F(None,V,U16,U32)]
class Ops(C.Structure):
    _fields_=[('ctx',V),*zip(('read32','read16','write32','discard','enqueue','free','credit','divert'),CB)]


def build(tmp):
    so=tmp/'indication.so'
    subprocess.run(['gcc','-O2','-Wall','-Wextra','-Werror','-std=c11','-fPIC','-shared',
                    FRONT/'rv32_indication.c',AGG/'rx_aggregate.c','-o',so],check=True)
    lib=C.CDLL(str(so))
    lib.rvind_step.argtypes=[C.POINTER(x) for x in (front.Layout,front.Bus,front.Consumer)]
    lib.rvind_step.restype=C.c_int
    lib.rxagg_begin.argtypes=[C.POINTER(State),U32];lib.rxagg_begin.restype=None
    lib.rxagg_consume_entry.argtypes=[C.POINTER(x) for x in (State,Config,Ops)]+[U32,U32,C.POINTER(Tail)]
    lib.rxagg_consume_entry.restype=C.c_int
    return lib


class Bus:
    def __init__(self,d):
        self.d=d;self.trace=[]
    def load(self,a,z=4):
        v=r.rd(self.d.u,a,z);self.trace.append(('load',a,z,v));return v
    def store(self,a,z,v):
        r.put(self.d.u,a,v,z);self.trace.append(('store',a,z,v))
    def delay(self,_):raise ValueError('Unexpected retry of fresh address generation')
    def mmio(self,a,v):
        need(a in self.d.ports,'Write to unknown fixture port')
        self.trace.append(('mmio',a,4,v))


def frontend(lib,d):
    bus=Bus(d);need(front.proposal(lib,bus)==0,'C reader did not consume indication')
    return [[a,z,v] for tag,*args in bus.trace if tag in ('mmio','store') for a,z,v in [args]], [
        row[-1] for row in bus.trace if row[0]=='block']


def assembly(lib,d):
    emitted=[];headers=[];discards=[];credits=[];links=[];ids=[];errors=[]
    def load(a,z):
        v=r.rd(d.u,a,z)
        if a==d.blocks[0]+0x78:links.append([a,z,v])
        if r.BANK_NC<=a<r.BANK_NC+4096 and z==2:ids.append([a,v])
        return v
    def write(_,a,v):
        need(a in d.bufs,'Unexpected source write');headers.append([a,4,v]);r.put(d.u,a,v)
    def enqueue(_, *args):emitted.append(list(args));return 0
    def fail(*_):raise ValueError('Unexpected free or singleton diversion')
    def checked(fallback,fn):
        def call(*args):
            if not errors:
                try:return fn(*args)
                except Exception as exc:errors.append(exc)
            return fallback
        return call
    fn=[lambda _,a:load(a,4),lambda _,a:load(a,2),write,lambda _,a:discards.append(a),enqueue,fail,
        lambda _,a,v:credits.append([a,v]),fail]
    funcs=[cb(checked(0 if i in (0,1,4) else None,fn[i])) for i,cb in enumerate(CB)]
    ops=Ops(None,*funcs);s=State();tail=Tail();u=d.u
    cfg=Config(r.rd(u,r.DATA+0x396c),r.rd(u,r.DATA+0x2ce4),r.rd(u,r.DATA+0x2a78,1))
    lib.rxagg_begin(C.byref(s),r.rd(u,d.rxd))
    pending=lib.rxagg_consume_entry(C.byref(s),C.byref(cfg),C.byref(ops),r.rd(u,d.adt),
                                   r.rd(u,d.adt+4),C.byref(tail))
    if errors:raise errors[0]
    need(pending in (0,1) and not s.count and not s.discard and not s.total,'Aggregate did not finish')
    if pending:credits.append([tail.raw,tail.token])
    return dict(enqueue=emitted,headers=headers,cache=discards,block_credits=credits,links=links,ids=ids)


def trial(lib,images,head,n,marker):
    def fresh():
        d=Many(*images);d.prepare(head,n,marker);return d
    d=fresh();u=d.u
    fw,blocks=frontend(lib,fresh());projection=assembly(lib,fresh())
    # Project the native run onto the reader's owned destinations independently of the C trace.
    stats=r.rd(u,r.DATA+0x1f18);credit=r.rd(u,r.DATA+0x1f08)
    owned={r.IND_IDX,r.IND_GEN,r.DATA+0x3908,r.DATA+0x1f40,d.adt+7,r.RECYCLE,r.RECYCLE+16382,
           stats+0x144,stats+0x148,stats+0x14c,*d.ports}
    if credit:owned.add(credit+0x40)
    writes=[];headers=[]
    def access(_u,op,a,z,v,_):
        if d.phase!='indication' or op==UC_MEM_READ:return
        row=[a,z,v&((1<<(8*z))-1)]
        if a in owned:writes.append(row)
        if a in d.bufs:headers.append(row)
    hook=u.hook_add(UC_HOOK_MEM_WRITE,access)
    d.phase='indication';d.hart=0
    try:need(d.call(r.PRODUCE)==0,'Native consumer did not return')
    finally:u.hook_del(hook)
    native=dict(enqueue=[args for _,args in d.in_calls],headers=headers,cache=d.cache_ops,
                block_credits=[[d.blocks[i],row[2]] for i,row in enumerate(d.recycles)],
                links=[row[1:] for row in d.link],ids=[row[1:] for row in d.rawreads])
    need(writes==fw,f'C reader writes differ: {writes} vs {fw}')
    for key in native:need(native[key]==projection[key],f'C aggregate {key}: {native[key]} vs {projection[key]}')
    need(sum(b[4] for b in blocks)==len(native['ids'])==n and all(
         [b[0],b[1],b[2],b[3],b[4]]==[d.blocks[i],d.blocks[i],d.blocks[i]+0x40000000,5*i,min(5,n-5*i)]
         for i,b in enumerate(blocks)),'C reader block geometry differs')
    return dict(head=head,fragments=n,marker=marker,reader_writes=writes,blocks=blocks,assembly=native)


def run():
    images=selected()
    with TemporaryDirectory(dir='/dev/shm') as t:
        lib=build(Path(t))
        rows=[trial(lib,images,h,n,m) for n in range(2,8) for h,m in ((37,0),(511,1))]
    return dict(code=digest(images[0]),published_data=digest(images[1]),trials=rows,
                source={str(p.relative_to(HERE)):sha(p) for p in (Path(__file__),FRONT/'rv32_indication.c',
                    FRONT/'rv32_indication.h',FRONT/'test_rv32_indication.py',AGG/'rx_aggregate.c',AGG/'rx_aggregate.h')},
                scope='independent projections of same valid input; not composed credit owners or a firmware image',
                modeled_inputs=True,physical=False)


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--write',action='store_true');args=ap.parse_args()
    report=run();raw=json.dumps(report,sort_keys=True,indent=2)+'\n';p=HERE/'FRONT.json'
    if args.write:p.write_text(raw)
    else:need(p.read_bytes()==raw.encode(),'Projection replay differs')
    print(len(report['trials']),'native reader/aggregate comparisons passed')

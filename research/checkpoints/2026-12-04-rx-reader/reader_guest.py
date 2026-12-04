"""Execute the public indication entry on an identified loader publication; all software FIFOs start empty."""
from pathlib import Path
import struct
import sys

from reader_build import HERE,WORK,INGRESS,SITE,ENTRY,digest,get,need,parent
from many_fifo import Many,IDS,flags,r
sys.path.insert(0,str(WORK/'workers/11-seven-fragment-linux'))
import qualify_many as oracle

FENCE=0x0ff0000f;ORDER=0x84054000;DIAG=0x840048f4;FORMAT=0x8401c6e4


class Reader(Many):
    def __init__(self,code,data):
        p=get(INGRESS/'PAIR.json');h=digest(code);self.is_reader=False;self.symbols={}
        stock=p['build']['selected'];pairs={stock['code']:stock['published_data'],
                                              p['build']['code']:p['loader']['rows']['candidate']['runtime_data']}
        if h not in pairs:
            new=get(HERE/'READER_PAIR.json');b=new['build']
            need(h==b['code'],'Unidentified reader CODE');pairs[h]=new['loader']['rows']['candidate']['runtime_data']
            self.symbols=b['symbols'];self.body_end=ENTRY+b['body_bytes'];self.is_reader=True
            need(code[SITE-r.CODE:SITE-r.CODE+4]==parent.image.jal(SITE,ENTRY) and
                 digest(code[ENTRY-r.CODE:self.body_end-r.CODE])==b['body_sha256'],'Misplaced reader code')
        need(digest(data)==pairs[h],'Reader requires matching runtime DATA')
        self.reader_hits=[];self.indication_fences=[];self.diagnostics=[];self.abi_inputs=[]
        super().__init__(code,data)

    def step(self,u,pc,z,context):
        if self.phase=='indication':
            if pc==SITE or self.is_reader and pc==ENTRY:self.reader_hits.append(pc)
            if pc==r.ENQUEUE:self.abi_inputs.append([u.reg_read(v) for v in r.R[10:17]])
            if (self.is_reader and ENTRY<=pc<self.body_end or ORDER<=pc<ORDER+20) and z==4:
                if self.code[pc-r.CODE:pc-r.CODE+4]==FENCE.to_bytes(4,'little'):self.indication_fences.append(pc)
            if self.is_reader and pc==self.symbols['rxr_discard']:
                self.pc=pc
                need(z==4 and r.rd(u,pc)==0xfc250073,'Unexpected cache op')
                self.cache_ops.append(u.reg_read(r.R[10]));u.reg_write(r.PC,pc+4);return
            if pc==DIAG:
                self.pc=pc;addr=u.reg_read(r.R[10])
                need(addr==FORMAT and bytes(u.mem_read(addr,26))==b'too many big pkt, abort \n\x00','Unbound reader diagnostic')
                self.diagnostics.append(addr);u.reg_write(r.PC,u.reg_read(r.R[1]));return
        super().step(u,pc,z,context)


def publications(code,data,head,n,marker):
    d=Reader(code,data);d.prepare(head,n,marker);u=d.u;empty=d.snapshot()
    d.phase='indication';d.hart=0;d.events=[]
    need(d.call(SITE)==0 and d.reader_hits==([SITE,ENTRY] if d.is_reader else [SITE]) and
         d.abi_inputs==[[IDS[j],1800,0,0,1,flags(n,j),d.split[j]] for j in range(n)],
         'Wrong public entry or seven-word enqueue ABI')
    need([row[2] for row in d.rawreads]==list(IDS[:n]) and
         d.recycles==[[16382,2,3]]+([[0,2,10]] if n>5 else []) and
         [x[1:] for x in d.link]==([[d.blocks[0]+0x78,4,d.blocks[1]]] if n>=5 else []) and
         not d.copies.launches and not d.sem and not d.io,'Wrong block handoff or premature downstream work')
    for j,entry in enumerate(d.snapshot_empty_stage()):
        need(entry==struct.pack('<IHHB3s',IDS[j],1800,d.split[j],flags(n,j)|1,b'\xa5'*3),'Bad real staging record')
    d.phase='staging';d.hart=3
    d.call(r.BLOCK,end=r.LOOP,regs={9:0x3fffffff,19:0x40000000,20:r.DATA+0x4594,23:0x2000,24:r.DATA+0x396c,26:r.PTR[1]})
    need(d.returned==list(IDS[:n]) and len(d.shots)==len(d.publications)==n and len(d.slots)==3*n and
         d.sem==[['request',3,24],['grant',3,24],['release',3,24]]*n and d.held==empty,'Wrong staging publication')
    for j in range(n):d.verify_part(j)
    shots=tuple(d.shots);end=oracle.check_publications(n,marker,empty,shots)
    need(end==d.snapshot() and all(x==b'\xff'*4+bytes(5)+b'\xa5'*3 for x in d.snapshot_empty_stage()) and
         [v for _,rw,off,v in d.io if rw=='w' and off==0x188]==[(head+j+1)%512 for j in range(n)],'Incorrect final state')
    return empty,d.held,shots

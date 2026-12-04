"""Indication to seven distinct host slots, crossing the real five-record hardware block boundary."""
from hashlib import sha256
from pathlib import Path
import struct
import sys
from unicorn import UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ

HERE=Path(__file__).resolve().parent;CK=HERE.parent;ROOT=CK.parents[1]
INGRESS=CK/'2026-12-04-rx-staging-ingress';sys.path.insert(0,str(INGRESS))
from ingress_inputs import get,need,digest
import rx_native as r

IDS=(7,13,2,21,4,26,19)
BLOCK_INDEX=(3,10)
SIZES={2:(984,816),3:(901,451,448),4:(602,448,395,355),5:(521,347,311,349,272),
       6:(425,319,286,277,263,230),7:(400,340,280,245,210,185,140)}

def stimulus(n,marker):
    parts=SIZES[n];need(len(parts)==n and sum(parts)==r.TOTAL and all(32<v<1792 for v in parts),'Invalid test geometry')
    b=b''.join(sha256(struct.pack('<III',n,marker,i)).digest() for i in range(57))
    wire=struct.pack('<8I',(2<<27)|r.TOTAL,0,128,0,0,0,0,0)+r.ETH_HEADER+b[:r.TOTAL-32-14]
    return wire,[wire[sum(parts[:j]):sum(parts[:j+1])] for j in range(n)]

def flags(n,j):return (n<<5)|((j+1)<<2)|((j==n-1)<<1)

class Many(r.Guest):
    def prepare(self,head,n,marker,ports=None):
        self.init();u=self.u
        super().fixture(head,marker,'normal')
        self.n=n;self.packet,self.parts=stimulus(n,marker);self.split=SIZES[n]
        self.slidx=[(head+j)%512 for j in range(n)];self.sidx=[(self.stage_head+j)%128 for j in range(n)]
        self.hosts=[r.DEST+j*0x9000 for j in range(n)];self.bufs=[r.POOL+2048*k for k in IDS[:n]]
        self.blocks=[r.BANK+128*k for k in BLOCK_INDEX];self.rawreads=[];self.link=[];self.recycles=[]
        if ports is None:self.ports=(r.PORT,r.PORT+0x108)
        else:
            self.ports=ports
            need(len(set(ports))==2 and all(0<k<0xc0000000 and not k&3 for k in ports),'Invalid bound port address')
            for addr in sorted({k&~4095 for k in ports}):
                need(all(not (a<=addr<=z) for a,z,_ in u.mem_regions()),'Alias collides with fixture RAM')
                u.mem_map(addr,4096,r.RW)
                u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,self.bound_port,begin=addr,end=addr+4095)
            r.put(u,r.DATA+0x4610,ports[0]);r.put(u,r.DATA+0x2a9c,ports[1]-8)
        r.put(u,self.adt,self.blocks[0]);r.put(u,self.adt+4,((self.serial>>10)<<24)|(n<<4))
        before=self.snapshot_empty_stage()
        for j in range(n):
            if j>=2:u.mem_map(self.hosts[j],4096,r.RW)
            block,local=divmod(j,5);record=self.blocks[block]+24*local
            r.put(u,record+4,(self.split[j]<<16)|(int(j==n-1)<<30));r.put(u,record+16,IDS[j],2)
            r.put(u,self.bufs[j],0x00140006+j);u.mem_write(self.bufs[j]+128,self.parts[j])
            r.put(u,r.RINGS[0]+24*self.slidx[j]+12,(self.hosts[j]&0x3fffffff)|0x80000000)
            u.mem_write(self.hosts[j],b'\xa5'*4096)
        r.put(u,self.blocks[0]+0x78,self.blocks[1]);r.put(u,self.blocks[1]+0x78,0)
        r.put(u,r.RECYCLE,0xffff,2)
        need(before==self.snapshot_empty_stage()==[b'\xff'*4+bytes(5)+b'\xa5'*3]*n,
             'Hardware stimulus prefilled software staging records')
        def block_read(vm,op,a,width,v,_):
            if self.phase!='indication':return
            if a==self.blocks[0]+0x78:self.link.append([self.pc,a,width,r.rd(u,a,width)])
            if r.BANK_NC<=a<r.BANK_NC+4096 and width==2:
                self.rawreads.append([self.pc,a,r.rd(u,a,2)])
        for b in (r.BANK,r.BANK_NC):u.hook_add(UC_HOOK_MEM_READ,block_read,begin=b,end=b+4095)
        def recycle(vm,op,a,size,value,_):
            if self.phase=='indication':self.recycles.append([a-r.RECYCLE,size,value])
        u.hook_add(UC_HOOK_MEM_WRITE,recycle,begin=r.RECYCLE,end=r.RECYCLE+16383)

    def snapshot_empty_stage(self):
        return [bytes(self.u.mem_read(r.STAGE+k*12,12)) for k in self.sidx]

    def bound_port(self,u,op,a,n,v,_):
        need(self.phase=='indication' and op!=UC_MEM_READ and n==4 and a in self.ports,'Unexpected bound register access')
        self.chip.append([self.pc,a,v&0xffffffff])

    def execute(self,experimental=None):
        if experimental is None:
            pins=get(INGRESS/'PAIR.json')['build']
            modes={pins['selected']['code']:False,pins['scheduler_code']:False,pins['code']:True}
            experimental=modes[digest(self.code)]
        n=self.n;u=self.u;self.hart=0;self.phase='indication';self.events=[]
        from pair import ENTRY
        self.watched=(ENTRY,)
        ret=self.call(r.PRODUCE)
        need(ret==0 and self.entered==([ENTRY]*n if experimental else []) and
             self.in_calls==[(r.CODE+0xc900,[IDS[j],1800,0,0,1,flags(n,j),self.split[j]]) for j in range(n)] and
             [row[2] for row in self.rawreads]==list(IDS[:n]),'Indication path did not read/produce every real radio record')
        need((len(self.link)==int(n>=5)) and (not self.link or self.link==[[r.CODE+0xc65e,self.blocks[0]+0x78,4,self.blocks[1]]]),
             'Descriptor-chain link access disagrees with the hardware block boundary')
        want_recycle=[[16382,2,3]]+([[0,2,10]] if n>5 else [])
        need(self.recycles==want_recycle and r.rd(u,r.DATA+0x1f40,2)==int(n>5),'Wrong hardware block recycle sequence')
        self.staging_bytes=self.snapshot_empty_stage()
        for j,k in enumerate(self.sidx):
            need(self.staging_bytes[j]==struct.pack('<IHHB3s',IDS[j],1800,self.split[j],flags(n,j)|1,b'\xa5'*3),
                 'Native staging record differs before consumer')
        need(r.rd(u,r.STAGE_IN,2)==(self.stage_head+n)%128 and r.rd(u,r.STAGE_OUT,2)==self.stage_head and
             len(self.writes)==4*n and not self.io and not self.copies.launches and not self.sem,'Producer also consumed its work')
        self.phase='staging';self.hart=3
        self.call(r.BLOCK,end=r.LOOP,regs={9:0x3fffffff,19:0x40000000,20:r.DATA+0x4594,23:0x2000,24:r.DATA+0x396c,26:r.PTR[1]})
        need(self.returned==list(IDS[:n]) and len(self.shots)==n and len(self.publications)==n and
             self.snapshot_empty_stage()==[b'\xff'*4+bytes(5)+b'\xa5'*3]*n and len(self.slots)==3*n and
             self.entered==([ENTRY]*n if experimental else []),'Staging clear, callback count or source return differs')
        for j in range(n):
            self.verify_part(j)
            for k,(s,page) in enumerate(self.shots[j]):
                owner=bool(int.from_bytes(s[:4],'little')&1)
                want=self.parts[k] if k<=j else b''
                need(owner==(k<=j) and page==want+b'\xa5'*(2048-len(want)),'Premature or misplaced host publication')
        need(self.held is not None and all(not int.from_bytes(s[:4],'little')&1 and p==b'\xa5'*2048 for s,p in self.held),
             'First early DONE made a packet visible')
        need(self.sem==[['request',3,24],['grant',3,24],['release',3,24]]*n and
             [v for _,rw,off,v in self.io if rw=='w']==[(self.head+j+1)%512 for j in range(n)] and
             all(off==0x188 for _,_,off,_ in self.io) and r.rd(u,r.STAGE_OUT,2)==(self.stage_head+n)%128,
             'Lost ownership/order at wrap')
        unit=['publish-call','writer','extra','info','fence','owner','fence','index','free','id','stage-clear']
        need(self.events==['enqueue','stage-owner']*n+unit*n,'Cross-actor event sequence differs')
        return self.shots

    def verify_part(self,j):
        u=self.u;source=(self.bufs[j]&0x3fffffff|0x80000000)+128;n=self.n
        meta=(r.TOTAL<<3)|1 if j==0 else 0x00140006+j
        need(self.publications[j]==[r.CODE+0xe6fa,[source,1800,0,0,0,flags(n,j)>>2,self.split[j],int(j==n-1),meta]] and
             self.copies.completed[j]==[source,(self.hosts[j]&0x3fffffff)|0x80000000,self.split[j]] and
             r.rd(u,r.FREE_IDS+2*((0x3fff+j)%0x4000),2)==IDS[j] and
             bytes(u.mem_read(self.hosts[j],4096))==self.parts[j]+b'\xa5'*(4096-self.split[j]),'Fragment ABI, guard or free-ID mismatch')
        ctrl,info,extra,dest,*_=struct.unpack('<6I',self.shots[-1][j][0])
        need(ctrl&0x3fffffff==(1|(self.split[j]<<1)|(1800<<15)|(int(j==n-1)<<29)) and
             info>>29==n and extra==meta and dest==self.copies.completed[j][1],'Host descriptor does not encode this packet')

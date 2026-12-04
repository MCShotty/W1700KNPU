"""One emulated radio endpoint: route the firmware's seven credit words to the stopped PCI owner."""
import struct

RINGS=('rro0','rro2','msdu0','msdu1','msdu2','rro-ind','txfree0')
OFFSETS=(0xd4580,0xd8560,0xd45a0,0xd45b0,0xd45c0,0xa040,0xd4590)
COUNTS=(1536,1024,256,512,1024,1536,512)


class Endpoint:
    def __init__(self,host,guest,base,rings,declared=()):
        self.host,self.guest=host,guest
        if base!=0x20000000 or [(rings[n]['bar'],rings[n]['n']) for n in RINGS]!=list(zip(OFFSETS,COUNTS)):
            raise ValueError('Changed dual-PCI endpoint ring contract')
        self.cells=[base+x+8 for x in OFFSETS]
        self.readable={a+v for a in self.cells for v in (-4,0,4)}
        self.pages=sorted({a&~4095 for a in self.readable})
        self.writes=[];self.reads=0;self.mapped=[]
        self.declared=tuple(declared);self.shadow={}
        self.observe=None;self.seen_after=set()

    def attach(self,cmd):
        ix={(0x10,0,0x200d4580):(0,), (0x12,0,0x200d8560):(1,),
            (0x1f,0,0):(2,3,4,5,6),(0x12,24,0):(),(0x17,24,0):()}[cmd]
        self.expected=[(self.cells[i],COUNTS[i]-1) for i in ix];self.writes=[];self.reads=0;self.seen_after.clear()
        regs=list(self.guest.mem_regions())
        occupied={p:mode for p in self.pages for a,z,mode in regs if a<=p<=z}
        if occupied:
            if self.declared!=tuple(self.pages) or occupied!={p:7 for p in self.pages}:
                raise ValueError('NPU endpoint already mapped without its registered owner')
            for p in self.pages:
                if bytes(self.guest.mem_read(p,4096))!=self.shadow.get(p,bytes(4096)):
                    raise ValueError('Untracked modification of precursor PCI register model')
        elif self.declared:raise ValueError('Missing original PCI model pages')
        for page in self.pages:
            if self.declared:self.guest.mem_unmap(page,4096)
            self.guest.mmio_map(page,4096,self.read,page,self.write,page);self.mapped.append(page)

    def read(self,vm,off,n,page):
        a=page+off
        if a not in self.readable or n!=4:raise ValueError('Unexpected PCI register read '+hex(a))
        self.reads+=1
        v=int.from_bytes(self.host.mem_read(a,4),'little')
        if self.observe and a not in self.seen_after and any(address==a for address,_,_ in self.writes):
            self.observe('readback',a,v,None);self.seen_after.add(a)
        return v

    def write(self,vm,off,n,value,page):
        a=page+off;i=len(self.writes)
        if n!=4 or i>=len(self.expected) or self.expected[i]!=(a,value):
            raise ValueError('Unexpected PCI credit store '+str((hex(a),n,value)))
        self.writes.append((a,value,int.from_bytes(self.host.mem_read(a,4),'little')))
        self.host.mem_write(a,struct.pack('<I',value))
        if self.observe:self.observe('store',a,value,self.writes[-1][2])

    def detach(self):
        for p in reversed(self.mapped):
            self.guest.mem_unmap(p,4096)
            if self.declared:
                shadow=bytearray(self.shadow.get(p,bytes(4096)))
                for a in self.readable:
                    if a&~4095==p:shadow[a-p:a-p+4]=self.host.mem_read(a,4)
                self.guest.mem_map(p,4096,7);self.guest.mem_write(p,bytes(shadow));self.shadow[p]=bytes(shadow)
        self.mapped.clear()

    def result(self,success):
        if success and [(a,v) for a,v,_ in self.writes]!=self.expected:
            raise ValueError('Incomplete native PCI credit stores')
        return dict(reads=self.reads,stores=self.writes)

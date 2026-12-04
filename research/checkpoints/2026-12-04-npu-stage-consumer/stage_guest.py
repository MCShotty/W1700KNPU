"""An identified loader image, a real indication producer, and the public post-admission stage slice."""
import struct
from unicorn import UcError
from unicorn.riscv_const import UC_RISCV_REG_MSTATUS

from stage_build import HERE,READER,SITE,ENTRY,RESUME,END,image,get,need,digest,reader
from reader_guest import Reader
from many_fifo import Many,IDS,flags,r

NORMAL=0x8400e6fa;RETRY=0x8400e7da
LIVE={9:0x3fffffff,19:0x40000000,20:r.DATA+0x4594,21:r.DATA+0x472c,23:0x2000,24:r.DATA+0x396c,26:r.PTR[1]}
SP=r.TOP+0x4000


class Consumer(Reader):
    def __init__(self,code,data):
        self.is_stage=code[SITE-r.CODE:SITE-r.CODE+4]==image.jal(SITE,ENTRY)
        self.stage_symbols={};self.stage_hits=[];self.calls15=[];self.delays15=[];self.free15=[];self.attempts15=0
        self.active15=None;self.stage_work=[];self.stage_events=[];self.pos15=None
        if not self.is_stage:
            super().__init__(code,data);return
        doc=get(HERE/'STAGE_PAIR.json');prior=get(READER/'READER_PAIR.json')['build'];meta=doc['build']
        need((digest(code),digest(data))==(meta['code'],doc['loader']['rows']['candidate']['runtime_data']) and
             digest(code[ENTRY-r.CODE:ENTRY-r.CODE+meta['body_bytes']])==meta['body_sha256'] and
             code[reader.SITE-r.CODE:reader.SITE-r.CODE+4]==image.jal(reader.SITE,reader.ENTRY) and
             digest(code[prior['entry']-r.CODE:prior['entry']-r.CODE+prior['body_bytes']])==prior['body_sha256'],
             'Consumer guest requires both exact loader outputs and its linked reader')
        self.is_reader=True;self.symbols=prior['symbols'];self.body_end=reader.ENTRY+prior['body_bytes']
        self.stage_symbols=meta['symbols'];self.stage_end=ENTRY+meta['body_bytes']
        self.reader_hits=[];self.indication_fences=[];self.diagnostics=[];self.abi_inputs=[]
        Many.__init__(self,code,data)

    def step(self,u,pc,z,context):
        if self.phase=='staging':
            if pc in (SITE,ENTRY):self.stage_hits.append(pc)
            if pc==RESUME:self.stage_work.append([u.reg_read(r.R[2]),r.rd(u,u.reg_read(r.R[2])+0x30)])
            if self.active15 is not None and pc==self.active15['return_pc']:
                self.active15['return']=u.reg_read(r.R[10]);self.stage_events.append(['scheduler-return',self.active15['return']])
                self.active15=None
            if pc==r.SITE:
                need(self.active15 is None,'Overlapping scheduler calls')
                ra=u.reg_read(r.R[1]);phase='retry' if self.attempts15 else 'first'
                item=dict(site=ra-4,phase=phase,args=[u.reg_read(i) for i in r.R[10:18]]+[r.rd(u,u.reg_read(r.R[2]))],
                          return_pc=ra)
                item['return']=None
                need((ENTRY<=ra-4<self.stage_end if self.is_stage else ra-4==(RETRY if self.attempts15 else NORMAL)),
                     'Scheduler invocation from outside the staged worker')
                self.calls15.append(item);self.active15=item;self.attempts15+=1;self.stage_events.append(['scheduler',phase])
            if pc==r.FREE:
                self.free15.append([u.reg_read(r.R[10]),len(self.calls15)]);self.attempts15=0
                self.stage_events.append(['source-free',u.reg_read(r.R[10])])
            if self.is_stage and pc==self.stage_symbols['rxs_delay']:
                self.delays15.append(u.reg_read(r.R[10]))
            elif not self.is_stage:
                if pc==0x8400e5ce and u.reg_read(r.R[14])==10000:self.delays15.append(10000)
                if pc==0x8400e78c and u.reg_read(r.R[15])==8000:self.delays15.append(8000)
        super().step(u,pc,z,context)


def indicate(d):
    d.phase='indication';d.hart=0;d.events=[];n=d.n
    rc=d.call(reader.SITE)
    need(rc==0 and d.reader_hits==([reader.SITE,reader.ENTRY] if d.is_reader else [reader.SITE]) and
         d.abi_inputs==[[IDS[j],1800,0,0,1,flags(n,j),d.split[j]] for j in range(n)] and not d.copies.launches and
         not d.io and len(d.writes)==4*n and r.rd(d.u,r.STAGE_IN,2)==(d.stage_head+n)%128 and
         r.rd(d.u,r.STAGE_OUT,2)==d.stage_head,'Native indication failed to create the staged packet')
    for j,record in enumerate(d.snapshot_empty_stage()):
        need(record==struct.pack('<IHHB3s',IDS[j],1800,d.split[j],flags(n,j)|1,b'\xa5'*3),'Different native staged data')
    return rc


def prime(d,hart=3,work=1):
    u=d.u;d.phase='staging';d.hart=hart
    regs={1:r.STOP,2:SP,3:d.gp,**LIVE}
    for i in range(1,32):u.reg_write(r.R[i],regs.get(i,0x51000000+i))
    u.reg_write(UC_RISCV_REG_MSTATUS,8);u.mem_write(SP-0x400,b'\xa5'*0x500);r.put(u,SP+0x30,work)
    return SP


def iterate(d,hart=3,work=1,limit=1400000):
    u=d.u;sp=prime(d,hart,work)
    try:u.emu_start(SITE,r.LOOP,count=limit)
    except UcError as ex:raise ValueError(f'Staged worker stopped at {u.reg_read(r.PC):#x}') from ex
    need(u.reg_read(r.PC)==r.LOOP and u.reg_read(r.R[2])==sp,'Incomplete staged iteration at '+hex(u.reg_read(r.PC)))
    need(d.stage_hits==([SITE,ENTRY] if d.is_stage else [SITE]) and not d.active15,'Incorrect staging entry/return')
    return u.reg_read(r.PC)

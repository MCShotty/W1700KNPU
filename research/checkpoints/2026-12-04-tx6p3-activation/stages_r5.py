"""Observe the actual r5 RRO start before branching from the programmed current owner."""
import importlib.util
from hashlib import sha256
from unicorn import UC_HOOK_MEM_WRITE
from cohort import HW, R5, c, need
from bus import BAR

spec=importlib.util.spec_from_file_location('current_hw_stages',HW/'stages.py')
hw=importlib.util.module_from_spec(spec);spec.loader.exec_module(hw)
NAMES=('rro0','rro2','msdu0','msdu1','msdu2','rro-ind')


class Start(hw.Start):
    radio=R5
    series='r5'
    def rro(self,label):
        h,w,u=self.h,self.w,self.u;rows={r['name']:r for r in w.rows}
        def sample():
            return [[hw.rd(u,BAR+rows[n]['bar']+off) for off in (0,4,8,12)]+
                    [hw.rd(u,rows[n]['q']+52),w.pools[rows[n]['pool']]['used']] for n in NAMES]
        before=sample();masks=[hw.rd(u,c.MT+x,8) for x in (26968,26976)]
        need([x[2] for x in before]==[1535,1023,255,511,1023,1535] and all(x[4:]==[0,0] for x in before) and
             all(m&((1<<19)|(1<<20))==(1<<19)|(1<<20) for m in masks) and
             not masks[0]&sum(1<<i for i in (8,10,11,12,13,17)),'Incorrect RRO owner before r5 start')
        writes=[];adm=[];reg=len(w.napis);wire=self.wire.pos
        hs=[self.hook('mt76_npu_io_admit',lambda:adm.append(True))]
        for base in (BAR,0x21000000):
            hs.append(u.hook_add(UC_HOOK_MEM_WRITE,lambda vm,op,a,n,v,x:writes.append([a,n,v]),
                                 begin=base,end=base+0xfffff))
        try:
            pc=h.sym['mt7996_dma_rro_start'][0];rc=self.call(label,pc,(c.MT,))
            need(rc==0 and not writes and not self.napi and adm==[True] and before==sample()
                 and self.wire.pos==wire==339 and reg==len(w.napis) and masks==[hw.rd(u,c.MT+x,8) for x in (26968,26976)],
                 'Current radio changed firmware credits or host pollers')
        finally:
            for hook in hs:u.hook_del(hook)
        hw.write(self.out/(label+'.json'),dict(module=self.radio,entry=pc,body=sha256(u.mem_read(pc,636)).hexdigest(),
             rc=rc,credits=[x[2] for x in before],queued=[x[4] for x in before],generic_refills=0,
             host_pollers=[19,20],napi_masks=masks,bar_writes=writes,native_admissions=len(adm),wire=wire))

    def branches(self):
        self.rro(self.series+'-start')
        super().branches()

    def refill(self):self.rro(self.series+'-duplicate')

    def rpc(self,serial,packet):
        if self.stage!='v2-status':return super().rpc(serial,packet)
        a=c.g.words(packet)
        need(serial==340 and a[:6]==(63,0,0x3243514e,2,80,3),'Unexpected reporting transfer')
        return self.original_wire(serial,packet)


def exercise(h,w,wire,out,trial):Start(h,w,wire,out,trial).run()

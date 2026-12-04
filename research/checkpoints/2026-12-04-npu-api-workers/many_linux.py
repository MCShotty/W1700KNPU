"""Follow independently allocated NAPI pages and traverse the resulting skb with genuine Linux skb_copy_bits."""
from pathlib import Path
import shlex
import struct
import subprocess
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UcError,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ
from unicorn import arm64_const as ar
from many_fifo import HERE,SIZES,stimulus
from ingress_inputs import need,sha,digest
import sg_linux as sg
from sg_linux import radio,DEV,HW,DMA,REGMAP,ENTRIES,RING,SKB,STACK,TASK,A,PC,SP,put,rd,OBS

COPY_OUT=0x41c00000;MASK=(1<<64)-1

class Host(sg.Build):
    def __init__(self,tmp):
        super().__init__(tmp)
        args=shlex.split((radio.MT/'mt7996/.init.o.cmd').read_text().splitlines()[0].split(' := ',1)[1])
        obj=tmp/'many.o';exe=tmp/'many.elf'
        cmd=[*[a for a in args[:-4] if not a.startswith('-Wp,-MMD,')],'-g0','-iquote',str(radio.MT/'mt7996'),
             '-c','-o',obj,HERE/'many_fixture.c']
        subprocess.run(cmd,cwd=radio.MT,check=True,timeout=60)
        subprocess.run(['aarch64-linux-gnu-ld','--no-relax','-Ttext=0x17800000','-e','many_post',
                        '--defsym=rx_fixture='+hex(self.s['rx_fixture'][0]),'-o',exe,obj],check=True,timeout=45)
        self.s.update(radio.symbols(exe,lambda x:x.startswith('many_')))
        with exe.open('rb') as fd:
            for seg in ELFFile(fd).iter_segments():
                if seg['p_type']!='PT_LOAD' or not seg['p_memsz']:continue
                a=seg['p_vaddr'];bits=seg['p_flags'];perm=((bits&4)>>2)|(bits&2)|((bits&1)<<2)
                for p in range(a&~4095,(a+seg['p_memsz']+4095)&~4095,4096):self.pages[p]=self.pages.get(p,0)|perm
                if seg['p_filesz']:self.segments.append((a,seg.data()))
        self.copy={}
        with (radio.K/'vmlinux').open('rb') as fd:
            e=ELFFile(fd);sy=e.get_section_by_name('.symtab')
            for name in ('skb_copy_bits','__memcpy','__pi_memcpy_generic'):
                sym,=sy.get_symbol_by_name(name);sec=e.get_section(sym['st_shndx']);addr=sym['st_value']
                fd.seek(sec['sh_offset']+addr-sec['sh_addr']);body=fd.read(sym['st_size'])
                need(sec.name=='.text' and len(body)>0,'Missing native Linux traversal helper')
                self.kernel_regions.append((addr,body));self.copy[name]=(addr,len(body))
        self.identity.update(many_fixture=sha(exe),copy_functions={n:dict(entry=a,bytes=z,sha256=digest(next(
            b for p,b in self.kernel_regions if p==a))) for n,(a,z) in self.copy.items()})

    def rx(self,head,n,marker,snapshot,prefix,*,short=False,missing=False):
        split=SIZES[n];wire,parts=stimulus(n,marker);indices=[(head+j)%512 for j in range(n)]
        va=[self.layout[0]+0x41000000+j*0x9000+((128*j)&511) for j in range(n)]
        pages=[(self.layout[1]+(((v-self.layout[0])&MASK)>>12)*64)&MASK for v in va]
        dma=[0x87200000+j*0x9000 for j in range(n)]
        need(len(snapshot)==n and 1<=prefix<=n and all((x[0][0]&1)==int(j<prefix) and x[1]==(
             parts[j]+b'\xa5'*(2048-len(parts[j])) if j<prefix else b'\xa5'*2048) and
             struct.unpack_from('<I',x[0],12)[0]==dma[j] for j,x in enumerate(snapshot)),'Host input not bound to native publication')
        u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);segments=self.segments+self.kernel_regions;maps=dict(self.pages)
        for a,b in self.kernel_regions:
            for p in range(a&~4095,(a+len(b)+4095)&~4095,4096):maps[p]=5
        for a,z in ((DEV,65536),(ENTRIES,0x5000),(RING,0x3000),(STACK,0x8000),*[(p,4096) for p in
                    (HW,0x40800000,0x40900000,0x40a00000,DMA,REGMAP,0x40f00000,SKB,TASK,OBS,COPY_OUT)],
                    *[(p&~4095,4096) for p in va+pages]):
            for p in range(a,a+z,4096):need(maps.get(p,3)==3,'Mapping collision');maps[p]=3
        for p in range(radio.l.SERV,radio.l.SERV+65536,4096):maps[p]=5
        end=radio.l.END;maps[end]=5
        for a,perm in maps.items():u.mem_map(a,4096,perm)
        for a,b in segments:u.mem_write(a,b)
        u.reg_write(ar.UC_ARM64_REG_SP_EL0,TASK);sp=STACK+0x7f00
        def reg(k):return u.reg_read(A[k])
        def enter(pc,args):
            for k,v in enumerate(args):u.reg_write(A[k],v)
            u.reg_write(SP,sp);u.reg_write(A[30],end);u.reg_write(PC,pc)
        def call(pc,args):
            enter(pc,args);u.emu_start(pc,end,count=60000)
            need(u.reg_read(PC)==end and u.reg_read(SP)==sp,'Observation/helper did not return');return reg(0)
        s=self.s;q=DEV+13416+128*19;napi=DEV+0x960+496*19;posted=n-int(short);next_head=(head+n)%512
        need(call(s['many_post'][0],[self.ops,head,n,posted,1])==napi,'Typed queue setup failed')
        ep=[ENTRIES+40*i for i in indices]
        for j,(slot,page) in enumerate(snapshot):
            u.mem_write(RING+indices[j]*24,slot);u.mem_write(va[j],page)
            need((rd(u,ep[j],8),rd(u,ep[j]+16,8),rd(u,ep[j]+32,2))==(va[j],dma[j],1800),'Typed posted page mismatch')
        if missing:put(u,ep[-1],0,8)
        def retained():return [bytes(u.mem_read(q,128)),*[bytes(u.mem_read(p,40)) for p in ep]]
        before=retained();seen=[];sync=[];attached=[];services=[];events=[];last=0;bound=None;front=None;credit=[]
        marks={s[k][0]:k for k in ('mt76_npu_rx_poll','mt76_npu_io_admit','mt7996_queue_rx_skb','mt7996_mac_fill_rx',
                    'mt76_rx','mt76_rx_poll_complete','mt76_rx_complete','mt76_rx_convert','mt76_npu_fill_rx_queue')}
        def ring(vm,op,a,size,v,_):
            j=indices.index((a-RING)//24);off=(a-RING)%24
            need(op==UC_MEM_READ and size==4 and off in (0,4),'Unexpected host descriptor store/access')
            seen.append([j,off]);events.append(['ctrl' if not off else 'info',j])
        u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,ring,begin=RING,end=RING+12287)
        def step(vm,pc,sz,_):
            nonlocal last,bound,front
            prev,last=last,pc
            if bound is not None:
                name,j,ra=bound;a,z=self.native[name]
                if pc==ra:
                    need(a<=prev<a+z,'Not an actual native helper return')
                    if name=='skb_add_rx_frag_netmem':
                        need(rd(u,SKB+112)==sum(split[:j+1]) and rd(u,SKB+116)==sum(split[1:j+1]),'Fragment size lost')
                        attached.append(j);events.append(['append',j])
                    else:
                        need(reg(0)==va[0]+32 and rd(u,SKB+112)==1768 and rd(u,SKB+116)==sum(split[1:]),'Header pull mismatch')
                        events.append(['pull',32])
                    bound=None
                else:need(a<=pc<a+z,'Control left selected kernel helper before return')
            if pc in marks:
                name=marks[pc];events.append([name])
                if name=='mt76_npu_fill_rx_queue':front=name;u.emu_stop();return
                if name=='mt7996_queue_rx_skb':
                    need(s['mt76_npu_rx_poll'][0]<=prev<sum(s['mt76_npu_rx_poll']) and
                         rd(u,prev)&0xfffffc1f==0xd63f0000 and reg(30)==prev+4 and
                         (reg(0),reg(1),reg(2))==(DEV,19,SKB) and STACK<=reg(3)<STACK+0x8000 and
                         rd(u,reg(3))==struct.unpack_from('<I',snapshot[-1][0],4)[0],'Wrong radio callback or last metadata')
            if s['mt76_npu_rx_poll'][0]<=pc<sum(s['mt76_npu_rx_poll']) and rd(u,pc)==0xd50331bf:events.append(['dmb'])
            if pc not in self.services:return
            name=self.services[pc];services.append(name);a,b,k,d,e,f=[reg(i) for i in range(6)]
            if name=='__dma_sync_single_for_cpu':
                j=len(sync);need(j<n and (a,b,k,d)==(DMA,dma[j],1800,2) and len(seen)==2*n,'Synced incomplete/wrong backing')
                sync.append(j);events.append(['sync',j])
            elif name=='napi_build_skb':
                need((a,b)==(va[0],2120) and sync==[0],'Wrong linear head');u.reg_write(A[0],SKB);u.reg_write(A[1],va[0])
                u.reg_write(PC,s['sg_skb'][0]);return
            elif name=='skb_add_rx_frag_netmem':
                j=1+len(attached)
                need(s['mt76_npu_rx_poll'][0]<=prev<sum(s['mt76_npu_rx_poll']) and reg(30)==prev+4 and
                     j<n and (a,b,k,d,e,f)==(SKB,j-1,pages[j],va[j]&4095,split[j],2120) and
                     rd(u,SKB+112)==sum(split[:j]) and rd(u,SKB+116)==sum(split[1:j]),'Wrong native fragment helper call')
                bound=(name,j,reg(30));u.reg_write(PC,self.native[name][0]);return
            elif name=='skb_pull':
                need((a,b)==(SKB,32) and s['mt7996_mac_fill_rx'][0]<=prev<sum(s['mt7996_mac_fill_rx']),'Wrong header pull')
                bound=(name,0,reg(30));u.reg_write(PC,self.native[name][0]);return
            elif name=='regmap_write':
                need((a,b,k)==(REGMAP,0x30d18c,next_head) and rd(u,q+44,2)==next_head and rd(u,q+52)==0 and
                     all(rd(u,p,8)==0 for p in ep) and not credit,'Consumed less than the entire packet')
                credit.append(k);events.append(['consumer',k])
            elif name=='ieee80211_rx_list':
                need((a,b,k)==(HW,0,SKB) and s['mt76_rx_complete'][0]<=prev<sum(s['mt76_rx_complete']) and
                     reg(30)==prev+4 and rd(u,prev)&0xfc000000==0x94000000 and STACK<=d<STACK+0x8000 and
                     rd(u,d,8)==rd(u,d+8,8)==d,'Wrong mac80211 frontier')
                front=name;events.append([name]);u.emu_stop();return
            else:raise ValueError('Unmodeled many-fragment service: '+name)
            u.reg_write(A[0],0);u.reg_write(PC,reg(30))
        hook=u.hook_add(UC_HOOK_CODE,step);enter(s['mt76_npu_rx_poll'][0],[napi,1])
        u.emu_start(s['mt76_npu_rx_poll'][0],end,count=70000);u.hook_del(hook)
        complete=prefix==n and not short and not missing
        extent=1 if short else min(prefix+1,n)
        wants=[[j,off] for j in range(extent) for off in ((0,4) if j<prefix else (0,))]
        need(seen==wants and events.count(['dmb'])==min(extent,prefix) and
             front==('ieee80211_rx_list' if complete else 'mt76_npu_fill_rx_queue') and
             all(bytes(u.mem_read(RING+i*24,24))==snapshot[j][0] for j,i in enumerate(indices)),'Incorrect NAPI admission frontier')
        traversal=None
        if complete:
            need(sync==list(range(n)) and attached==list(range(1,n)) and len(credit)==1 and bound is None and
                 events.count(['pull',32])==1,'Missing fragment transfer, credit, or actual helper return')
            call(s['many_view'][0],[SKB,OBS]);length=9+4*(n-1)
            observed=list(struct.unpack('<'+'Q'*length,u.mem_read(OBS,length*8)))
            need(observed[:9]==[1768,split[0]-32,sum(split[1:]),va[0]+32,n-1,2696+2120*(n-1),1,2412,0] and
                 observed[9:]==[x for j in range(1,n) for x in (pages[j],va[j]&4095,split[j],va[j])],'Typed skb differs')
            copies=[];ranges=list(self.copy.values())
            def copying(vm,pc,sz,_):
                need(any(a<=pc<a+z for a,z in ranges),'Kernel readback left measured code')
                if pc==self.copy['__memcpy'][0]:copies.append([reg(0),reg(1),reg(2)])
            saved=bytes(u.mem_read(SKB,224));watch=u.hook_add(UC_HOOK_CODE,copying)
            u.mem_write(COPY_OUT,b'\xa5'*4096)
            need(call(self.copy['skb_copy_bits'][0],[SKB,0,COPY_OUT,1768])==0,'Linux rejected valid nonlinear skb copy')
            u.hook_del(watch);wanted=[[COPY_OUT,va[0]+32,split[0]-32]]
            wanted.extend([COPY_OUT+sum(split[:j])-32,va[j],split[j]] for j in range(1,n))
            need(copies==wanted and bytes(u.mem_read(COPY_OUT,4096))==wire[32:]+b'\xa5'*(4096-1768) and
                 bytes(u.mem_read(SKB,224))==saved,'Kernel itself did not traverse the intended spans')
            traversal=dict(size=1768,sha256=digest(bytes(u.mem_read(COPY_OUT,1768))),memcpy=copies,typed=observed)
        else:need(before==retained() and not services and not credit and not attached,'Partial host packet consumed any buffer')
        return dict(n=n,head=head,marker=marker,prefix=prefix,short=short,missing=missing,frontier=front,
                    events=events,reads=seen,credit=credit,attached=attached,traversal=traversal,physical=False)

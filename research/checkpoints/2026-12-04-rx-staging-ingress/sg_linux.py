"""Native two-page NAPI/radio path using the original linked kernel fragment helper."""
import gc
from pathlib import Path
import shlex
import struct
import subprocess
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UcError,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ
from unicorn import arm64_const as ar
from ingress_inputs import HERE,ROOT,need,sha,digest
import radio
from radio import DEV,HW,DMA,REGMAP,ENTRIES,RING,SKB,STACK,TASK,A,SP,PC,put,rd
from rx_native import SPLIT,TOTAL,stimulus

MASK=(1<<64)-1;OBS=0x41b00000


class Build(radio.Build):
    def __init__(self,tmp):
        super().__init__(tmp)
        src=HERE/'sg_fixture.c';obj=tmp/'scatter.o';exe=tmp/'scatter.elf'
        args=shlex.split((radio.MT/'mt7996/.init.o.cmd').read_text().splitlines()[0].split(' := ',1)[1])
        cmd=[*[a for a in args[:-4] if not a.startswith('-Wp,-MMD,')],'-g0','-iquote',str(radio.MT/'mt7996'),'-c','-o',obj,src]
        subprocess.run(cmd,cwd=radio.MT,check=True,capture_output=True,timeout=45)
        initial=obj.read_bytes();subprocess.run(cmd,cwd=radio.MT,check=True,capture_output=True,timeout=45)
        need(initial==obj.read_bytes(),'Typed fixture differs across independent compilations')
        subprocess.run(['aarch64-linux-gnu-ld','--no-relax','-Ttext=0x17700000','-e','sg_fixture',
                        '--defsym=rx_fixture='+hex(self.s['rx_fixture'][0]),'-o',exe,obj],check=True,timeout=30)
        self.s.update(radio.symbols(exe,lambda n:n.startswith('sg_')))
        with exe.open('rb') as fd:
            e=ELFFile(fd);sy=e.get_section_by_name('.symtab');lay,=sy.get_symbol_by_name('sg_layout')
            sect=e.get_section(lay['st_shndx']);off=lay['st_value']-sect['sh_addr'];self.layout=list(struct.unpack('<18Q',sect.data()[off:off+144]))
            for seg in e.iter_segments():
                if seg['p_type']!='PT_LOAD' or not seg['p_memsz']:continue
                a=seg['p_vaddr'];bits=seg['p_flags'];perms=((bits&4)>>2)|(bits&2)|((bits&1)<<2)
                for p in range(a&~4095,(a+seg['p_memsz']+4095)&~4095,4096):self.pages[p]=self.pages.get(p,0)|perms
                if seg['p_filesz']:self.segments.append((a,seg.data()))
        offset,vmem,shift,size,first,second,*_=self.layout
        need(offset==0xffffff8000000000 and vmem==0xfffffffec0000000 and shift==12 and size==64 and
             first==offset+0x41000000 and second==offset+0x41009080 and self.layout[6:]==
             [116,208,48,224,2696,16,112,184,188,192,200,320],'Different Linux direct-map or skb layout')
        self.va=(first,second);self.pg=tuple((vmem+(((a-offset)&MASK)>>12)*size)&MASK for a in self.va)
        self.native={};self.kernel_regions=[]
        need(sha(radio.K/'vmlinux')==radio.KERNEL,'Kernel bytes drifted')
        with (radio.K/'vmlinux').open('rb') as fd:
            e=ELFFile(fd);sy=e.get_section_by_name('.symtab')
            for name in ('skb_add_rx_frag_netmem','skb_pull'):
                sym,=sy.get_symbol_by_name(name);sec=e.get_section(sym['st_shndx']);address=sym['st_value']
                fd.seek(sec['sh_offset']+address-sec['sh_addr']);body=fd.read(sym['st_size'])
                need(sec.name=='.text' and sym['st_info']['type']=='STT_FUNC','Unexpected kernel function')
                # Original linked addresses preserve PC-relative behavior. These two bodies make no calls.
                ins=list(Cs(CS_ARCH_ARM64,CS_MODE_ARM).disasm(body,address))
                need(sum(v.size for v in ins)==len(body) and not any(v.mnemonic in ('bl','blr') for v in ins),'Unresolved kernel helper calls')
                self.native[name]=(address,len(body));self.kernel_regions.append((address,body))
        self.identity.update(sg_fixture=sha(exe),layout=self.layout,kernel_functions={n:dict(entry=a,bytes=b,
             sha256=digest(next(v for p,v in self.kernel_regions if p==a))) for n,(a,b) in self.native.items()})

    def run(self,head,snapshot,mode,marker,split=SPLIT):
        need(mode in ('complete','first','queued-short','down','missing-posted') and len(snapshot)==2,'Unknown SG snapshot')
        first,second=self.va;pkt,parts=stimulus(marker,split)
        idx=(head,(head+1)%512);next_idx=(head+2)%512;ctrl=[struct.unpack_from('<I',s[0])[0] for s in snapshot]
        need(all(len(s)==24 and len(p)==2048 for s,p in snapshot) and ctrl[0]&1 and
             bool(ctrl[1]&1)==(mode!='first'),'Unexpected owner state')
        u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
        pages=dict(self.pages);regions=list(self.segments)
        for a,b in self.kernel_regions:
            for p in range(a&~4095,(a+len(b)+4095)&~4095,4096):pages[p]=5
            regions.append((a,b))
        for a,n in ((DEV,65536),(ENTRIES,0x5000),(RING,0x3000),(STACK,0x8000),*[(a,4096) for a in
                    (HW,0x40800000,0x40900000,0x40a00000,DMA,REGMAP,0x40f00000,SKB,TASK,OBS)],
                    *[(a&~4095,4096) for a in (*self.va,*self.pg)]):
            for p in range(a,a+n,4096):
                need(p not in pages or pages[p]==3,'Data/code collision');pages[p]=3
        pages[radio.l.END]=5
        for p in range(radio.l.SERV,radio.l.SERV+65536,4096):pages[p]=5
        for a,perms in pages.items():u.mem_map(a,4096,perms)
        for a,b in regions:u.mem_write(a,b)
        reg=lambda k:u.reg_read(A[k]);s=self.s;end=radio.l.END;sp=STACK+0x7f00
        u.reg_write(ar.UC_ARM64_REG_SP_EL0,TASK)
        def registers(pc,args):
            for k,v in enumerate(args):u.reg_write(A[k],v)
            u.reg_write(SP,sp);u.reg_write(A[30],end);u.reg_write(PC,pc)
        def fixture(pc,args):
            registers(pc,args);u.emu_start(pc,end,count=10000)
            need(u.reg_read(PC)==end and u.reg_read(SP)==sp,'Fixture did not return');return reg(0)
        napi=DEV+0x960+496*19;q=DEV+13416+128*19
        queued=1 if mode=='queued-short' else 2
        need(fixture(s['sg_fixture'][0],[self.ops,head,queued,int(mode!='down')])==napi,'Wrong typed queue')
        for j,k in enumerate(idx):
            u.mem_write(RING+k*24,snapshot[j][0]);u.mem_write(self.va[j],snapshot[j][1])
            need(rd(u,ENTRIES+40*k,8)==self.va[j] and rd(u,ENTRIES+40*k+16,8)==(0x87200000 if not j else 0x87209000),
                 'Posted page differs from actual DMA destination')
        if mode=='missing-posted':put(u,ENTRIES+40*idx[1],0,8)
        retained=[bytes(u.mem_read(q,128)),*[bytes(u.mem_read(ENTRIES+k*40,40)) for k in idx]]
        events=[];service=[];trace=[];last=0;frontier=None;pull_ret=None;frag_ret=None;helper=None
        complete=mode in ('complete','down');native=self.native
        watches={s[n][0]:n for n in ('mt76_npu_rx_poll','mt76_npu_io_admit','mt7996_queue_rx_skb','mt7996_mac_fill_rx',
                   'mt76_rx','mt76_rx_poll_complete','mt76_rx_complete','mt76_rx_convert','mt76_npu_fill_rx_queue')}
        def memory(vm,op,a,n,v,_):
            if RING<=a<RING+0x3000:
                j=idx.index((a-RING)//24);off=(a-RING)%24
                need(op==UC_MEM_READ and n==4 and off in (0,4),'Unexpected descriptor modification')
                events.append(('owner' if not off else 'info')+str(j));trace.append([j,off])
        u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,memory,begin=RING,end=RING+0x3000-1)
        def step(vm,pc,n,_):
            nonlocal last,frontier,pull_ret,frag_ret,helper
            prev,last=last,pc
            if helper:
                a,z,ret=helper
                need(a<=pc<z or pc==ret,'Kernel helper left its pinned body')
                if pc==ret:helper=None
            if pc==pull_ret:
                need(native['skb_pull'][0]<=prev<sum(native['skb_pull']) and reg(0)==first+32 and
                     rd(u,SKB+112)==TOTAL-32 and rd(u,SKB+116)==split[1],'Pull failed to preserve fragments')
                pull_ret=None;events.append('pull-return')
            if pc==frag_ret:
                need(native['skb_add_rx_frag_netmem'][0]<=prev<sum(native['skb_add_rx_frag_netmem']) and
                     rd(u,SKB+112)==TOTAL and rd(u,SKB+116)==split[1] and rd(u,SKB+184)==split[0],
                     'Fragment helper did not append the second page')
                frag_ret=None;events.append('frag-return')
            if pc in watches:
                name=watches[pc];events.append(name)
                if name=='mt7996_queue_rx_skb':
                    need(complete and s['mt76_npu_rx_poll'][0]<=prev<sum(s['mt76_npu_rx_poll']) and
                         rd(u,prev)&0xfffffc1f==0xd63f0000 and reg(30)==prev+4 and (reg(0),reg(1),reg(2))==(DEV,19,SKB) and
                         STACK<=reg(3)<STACK+0x8000 and rd(u,reg(3))==struct.unpack_from('<I',snapshot[1][0],4)[0] and
                         rd(u,SKB+112)==TOTAL and rd(u,SKB+116)==split[1] and rd(u,SKB+200,8)==first,
                         'Not an actual complete nonlinear packet handoff')
                if name=='mt76_npu_fill_rx_queue':frontier=name;u.emu_stop();return
            if s['mt76_npu_rx_poll'][0]<=pc<sum(s['mt76_npu_rx_poll']) and rd(u,pc)==0xd50331bf:
                events.append('dmb')
            if pc==native['skb_pull'][0]:
                need((reg(0),reg(1))==(SKB,32) and s['mt7996_mac_fill_rx'][0]<=reg(30)<sum(s['mt7996_mac_fill_rx']),
                     'Wrong actual header removal')
                pull_ret=reg(30);helper=(*[native['skb_pull'][0],sum(native['skb_pull'])],pull_ret);events.append('pull')
            if pc==native['skb_add_rx_frag_netmem'][0]:
                helper=(native['skb_add_rx_frag_netmem'][0],sum(native['skb_add_rx_frag_netmem']),frag_ret);events.append('kernel-frag')
            if pc not in self.services:return
            name=self.services[pc];args=[reg(k) for k in range(6)];a,b,k,d,e,f=args
            service.append(name);out=0
            if name=='__dma_sync_single_for_cpu':
                j=sum(v.startswith('sync') for v in events);need(j<2 and (a,b,k,d)==(DMA,0x87200000 if not j else 0x87209000,1800,2),
                                                                               'Wrong source DMA sync')
                need(trace==[[0,0],[0,4],[1,0],[1,4]],'Synced before both descriptor owners and metadata were seen')
                events.append('sync'+str(j))
            elif name=='napi_build_skb':
                need((a,b)==(first,2120) and events.count('build')==0,'Different skb backing')
                u.reg_write(A[0],SKB);u.reg_write(A[1],first);u.reg_write(PC,s['sg_skb'][0]);events.append('build');return
            elif name=='skb_add_rx_frag_netmem':
                need((a,b,k,d,e,f)==(SKB,0,self.pg[1],128,split[1],2120) and
                     s['mt76_npu_rx_poll'][0]<=prev<sum(s['mt76_npu_rx_poll']) and reg(30)==prev+4 and
                     rd(u,SKB+112)==split[0] and rd(u,SKB+116)==0,'Wrong real fragment arguments/page conversion')
                frag_ret=reg(30);u.reg_write(PC,native[name][0]);events.append('frag');return
            elif name=='regmap_write':
                need((a,b,k)==(REGMAP,0x30d18c,next_idx) and rd(u,q+44,2)==next_idx and rd(u,q+52)==0 and
                     all(rd(u,ENTRIES+40*i,8)==0 for i in idx),'Consumer advanced without two completed entries')
                events.append('consumer')
            elif name=='skb_pull':u.reg_write(PC,native[name][0]);return
            elif name=='ieee80211_rx_list':
                need(mode=='complete' and (a,b,k)==(HW,0,SKB) and s['mt76_rx_complete'][0]<=prev<sum(s['mt76_rx_complete']) and
                     rd(u,prev)&0xfc000000==0x94000000 and reg(30)==prev+4 and STACK<=d<STACK+0x8000 and
                     rd(u,d,8)==rd(u,d+8,8)==d,'Wrong mac80211 entry')
                frontier=name;events.append(name);u.emu_stop();return
            elif name=='sk_skb_reason_drop':
                need(mode=='down' and (a,b,k)==(0,SKB,2),'Unexpected Linux RX drop')
                frontier=name;events.append(name);u.emu_stop();return
            else:raise ValueError('Unmodeled SG service: '+str((name,list(map(hex,args)),events)))
            u.reg_write(A[0],out);u.reg_write(PC,reg(30))
        hook=u.hook_add(UC_HOOK_CODE,step);registers(s['mt76_npu_rx_poll'][0],[napi,1])
        try:u.emu_start(s['mt76_npu_rx_poll'][0],end,count=50000)
        except UcError as e:raise ValueError(f'SG guest PC={u.reg_read(PC):#x}, last={last:#x} events={events} services={service}') from e
        need(frontier is not None and all(bytes(u.mem_read(RING+k*24,24))==snapshot[j][0] for j,k in enumerate(idx)),
             'Missing frontier or altered device descriptors')
        # skb_shared_info lives beyond the linear payload in page 0; packet bytes themselves remain intact.
        need(bytes(u.mem_read(first,split[0]))==parts[0] and bytes(u.mem_read(second,2048))==snapshot[1][1],
             'Nonlinear input data changed')
        u.hook_del(hook);observation=None;packet_hash=None
        if complete:
            need(frontier==('ieee80211_rx_list' if mode=='complete' else 'sk_skb_reason_drop') and
                 events.count('sync0')==events.count('sync1')==events.count('consumer')==1 and
                 events.count('kernel-frag')==events.count('frag-return')==1 and
                 events.count('pull')==events.count('pull-return')==int(mode=='complete') and helper is None,
                 'Missing obligatory helper return or packet transfer')
            fixture(s['sg_observe'][0],[SKB,OBS]);observation=list(struct.unpack('<18Q',u.mem_read(OBS,144)))
            translated=mode=='complete';expected=[TOTAL-32 if translated else TOTAL,split[1],split[0]-32 if translated else split[0],
                 split[0],1800,first,first+32 if translated else first,1,self.pg[1],128,split[1]]
            need(observation[:11]==expected and observation[14]==self.layout[10]+2120 and
                 observation[15]==second and observation[16:]==list(self.pg),'Wrong nonlinear skb geometry or page address')
            if translated:need(observation[11:14]==[1,2412,0],'Wrong converted receive status')
            payload=bytes(u.mem_read(observation[6],observation[2]))+bytes(u.mem_read(observation[15],observation[10]))
            need(payload==(pkt[32:] if translated else pkt),'Missing bytes across fragment boundary')
            packet_hash=digest(payload)
        else:
            need(frontier=='mt76_npu_fill_rx_queue' and not service and retained==
                 [bytes(u.mem_read(q,128)),*[bytes(u.mem_read(ENTRIES+k*40,40)) for k in idx]],
                 'Incomplete packet consumed a posted buffer')
        return dict(mode=mode,head=head,marker=marker,split=list(split),frontier=frontier,trace=trace,events=events,
                    services=service,skb=observation,pages=[digest(p) for _,p in snapshot],descriptors=[digest(s) for s,_ in snapshot],
                    payload=packet_hash,completed=complete,physical=False,irq_injected=False,mac80211_acceptance=False)

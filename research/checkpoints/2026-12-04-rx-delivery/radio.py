"""Follow a firmware-produced slot into the linked r7 radio and mac80211 call boundary."""
from pathlib import Path
import shlex
import struct
import subprocess
import sys
from unicorn import Uc, UcError, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ
from unicorn import arm64_const as ar
from candidate import HERE, JOINT, ROOT, digest, need, sha
sys.path.insert(0, str(JOINT))
import cohort7
from irq_route import K, KERNEL

c = cohort7.c
l = c.l
A, PC, SP = l.A, l.PC, l.SP
put, rd = l.put, l.rd
MT = ROOT/'.local/npu-build-scratch/native-c2/dec03-e5a5-tx3-audit/radio/mt76'
DEV, HW, DMA, REGMAP = 0x40000000, 0x40700000, 0x40b00000, 0x40c00000
ENTRIES, RING, PAGE, SKB = 0x40d00000, 0x40e00000, 0x41000000, 0x41100000
STACK, TASK, KP = 0x41900000, 0x41a00000, 0x17500000
ETH = bytes.fromhex('02000000000202000000000188b5') + bytes(range(50))


def symbols(path, filter_name):
    with path.open('rb') as fd:
        elf = l.ELFFile(fd)
        return {s.name:(s['st_value'],s['st_size']) for s in elf.get_section_by_name('.symtab').iter_symbols()
                if s['st_shndx'] not in ('SHN_ABS','SHN_UNDEF') and filter_name(s.name)}


class Build:
    def __init__(self, tmp):
        self.elfs, services, _ = c._dma.make(tmp, cohort7.modules(True))
        self.services = {v:k for k,v in services.items()}
        self.ops, = [addr for addr,n in symbols(self.elfs[2], lambda s:s.startswith('drv_ops.')).values() if n >= 80]
        self.s = {}
        for module in self.elfs:
            self.s.update(symbols(module,lambda s:s.startswith(('mt76_','mt7996_'))))
        args = shlex.split((MT/'mt7996/.init.o.cmd').read_text().splitlines()[0].split(' := ',1)[1])
        need(args[-4:] == ['-c','-o','mt7996/init.o','mt7996/init.c'], 'Unexpected Kbuild compiler recipe')
        obj = tmp/'rx-fixture.o'
        exe = tmp/'rx-fixture.elf'
        cmd = [*[a for a in args[:-4] if not a.startswith('-Wp,-MMD,')],'-g0','-iquote',str(MT/'mt7996'),
               '-c','-o',obj,HERE/'radio_fixture.c']
        subprocess.run(cmd,cwd=MT,check=True,timeout=45)
        subprocess.run(['aarch64-linux-gnu-ld','--no-relax','-Ttext=0x17400000','-e','rx_fixture','-o',exe,obj],
                       check=True,timeout=45)
        self.elfs.append(exe)
        self.s.update(symbols(exe,lambda s:s.startswith('rx_')))
        self.pages={};self.segments=[]
        for path in self.elfs:
            with path.open('rb') as fd:
                for seg in l.ELFFile(fd).iter_segments():
                    if seg['p_type']!='PT_LOAD' or not seg['p_memsz']:continue
                    addr=seg['p_vaddr'];bits=seg['p_flags'];perms=((bits&4)>>2)|(bits&2)|((bits&1)<<2)
                    for p in range(addr&~4095,(addr+seg['p_memsz']+4095)&~4095,4096):
                        self.pages[p]=self.pages.get(p,0)|perms
                    if seg['p_filesz']:self.segments.append((addr,seg.data()))
        vmlinux = K/'vmlinux'
        need(sha(vmlinux)==KERNEL,'Different backing Linux for skb_pull')
        with vmlinux.open('rb') as fd:
            elf=l.ELFFile(fd);sym,=elf.get_section_by_name('.symtab').get_symbol_by_name('skb_pull')
            sec=elf.get_section(sym['st_shndx']);fd.seek(sec['sh_offset']+sym['st_value']-sec['sh_addr'])
            self.pull=fd.read(sym['st_size']);need(sec.name=='.text' and 4<=len(self.pull)<=512,'Invalid skb_pull body')
        self.identity=dict(modules={p.name:h for p,h,_,_ in cohort7.modules(True)},fixture=sha(exe),
                           kernel=KERNEL,skb_pull=digest(self.pull))

    def run(self, group, head, slot, page, mode, marker=0):
        need(mode in ('normal','down','naked','empty') and group in (0,1) and len(page)==100 and len(slot)==24,
             'Unexpected wireless fixture')
        u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
        for p,perms in self.pages.items():u.mem_map(p,4096,perms)
        for p,b in self.segments:u.mem_write(p,b)
        for a,n in [(DEV,0x10000), (ENTRIES,0x5000),(RING,0x3000),(STACK,0x8000),
                    *[(a,4096) for a in (HW,0x40800000,0x40900000,0x40a00000,DMA,REGMAP,0x40f00000,PAGE,SKB,TASK)]]:
            u.mem_map(a,n,3)
        u.mem_map(KP,4096,5);u.mem_write(KP,self.pull)
        u.mem_map(l.SERV,0x10000,5);u.mem_map(l.END,4096,5)
        s=self.s;reg=lambda k:u.reg_read(A[k]);last=0;stop=None;events=[];svc=[];reads=[];last_skb=None;pull_return=None
        ethernet=ETH if marker==0 else ETH[:14]+bytes(x^0x5a for x in ETH[14:])
        need(marker in (0,1),'Unknown stimulus')
        seen_pc=[];endpt=None;qid=19+group;tail=(head+1)%512
        q=DEV+13416+128*qid;entry=ENTRIES+40*head;desc=RING+24*head
        napi=DEV+0x960+496*qid;ctrl,info,extra,dma,_,_=struct.unpack('<6I',slot)
        need(dma==0x87200000 and bool(ctrl&1)==(mode!='empty'),'Input owner/DMA disagrees with mode')
        points={s[n][0]:n for n in ('mt76_npu_io_admit','mt76_npu_rx_poll','mt7996_queue_rx_skb',
                'mt7996_mac_fill_rx','mt76_rx','mt76_rx_poll_complete','mt76_rx_complete','mt76_rx_convert',
                'mt76_npu_fill_rx_queue','mt7996_mac_add_txs') if n in s}
        def registers(pc,args):
            for i,v in enumerate(args):u.reg_write(A[i],v)
            u.reg_write(A[30],l.END);u.reg_write(SP,STACK+0x7f00);u.reg_write(PC,pc)
        def guest(pc,args):
            registers(pc,args);u.emu_start(pc,l.END,count=10000)
            need(u.reg_read(PC)==l.END,'Unreturned typed fixture');return reg(0)
        u.reg_write(ar.UC_ARM64_REG_SP_EL0,TASK)
        need(guest(s['rx_fixture'][0],[self.ops,group,head,mode!='down'])==napi and
             rd(u,self.ops+64,8)==s['mt7996_queue_rx_skb'][0] and rd(u,entry,8)==PAGE and
             rd(u,q+44,2)==head and rd(u,q+52)==1,'Fixture/header disagrees with selected binary')
        u.mem_write(desc,slot);u.mem_write(PAGE,page)
        def read(vm,op,a,n,v,_):
            need(n==4 and (a-desc) in (0,4),'Different native RX descriptor read')
            reads.append(a-desc);events.append('read-owner' if a==desc else 'read-info')
        def trace(vm,pc,size,_):
            nonlocal last,stop,endpt,last_skb,pull_return
            prev,last=last,pc
            if pc==pull_return:
                need(KP<=prev<KP+len(self.pull) and reg(0)==rd(u,SKB+200,8)==PAGE+32 and rd(u,SKB+112)==64,
                     'Real Linux skb_pull did not transform the same skb')
                pull_return=None;events.append('Linux skb_pull return')
            if pc in points:
                name=points[pc];events.append(name);seen_pc.append([name,pc])
                if name=='mt7996_queue_rx_skb':
                    need(s['mt76_npu_rx_poll'][0]<=prev<sum(s['mt76_npu_rx_poll']) and
                         (rd(u,prev)&0xfffffc1f)==0xd63f0000 and reg(30)==prev+4 and
                         (reg(0),reg(1),reg(2))==(DEV,qid,SKB) and STACK<=reg(3)<STACK+0x8000 and
                         rd(u,reg(3))==info and rd(u,SKB+112)==96 and rd(u,SKB+200,8)==PAGE,
                         'Wrong native radio callback')
                if name=='mt76_rx':
                    need((reg(0),reg(1),reg(2))==(DEV,qid,SKB) and rd(u,SKB+200,8)==PAGE+32 and rd(u,SKB+112)==64,
                         'Radio passed wrong translated frame')
                if name in ('mt7996_mac_add_txs','mt76_npu_fill_rx_queue'):
                    if name=='mt7996_mac_add_txs':
                        need((reg(0),reg(1))==(DEV,PAGE+16) and s['mt7996_queue_rx_skb'][0]<=prev<sum(s['mt7996_queue_rx_skb']),
                             'Not the actual TXS dispatch')
                    stop=name;u.emu_stop();return
            if pc==KP:
                need((reg(0),reg(1))==(SKB,32) and rd(u,SKB+112)==96 and
                     s['mt7996_mac_fill_rx'][0]<=reg(30)<sum(s['mt7996_mac_fill_rx']),'Unexpected kernel skb_pull arguments')
                pull_return=reg(30)
                events.append('Linux skb_pull')
            if KP<=pc<KP+4096:need(pc<KP+len(self.pull),'skb_pull left qualified kernel text')
            if pc==s['mt76_npu_rx_poll'][0] or s['mt76_npu_rx_poll'][0]<pc<sum(s['mt76_npu_rx_poll']):
                if bytes(u.mem_read(pc,4))==bytes.fromhex('bf3103d5'):events.append('dmb oshld')
            if pc not in self.services:return
            name=self.services[pc];svc.append(name);a,b,k,d=[reg(i) for i in range(4)];out=0
            if name=='__dma_sync_single_for_cpu':
                need((a,b,k,d)==(DMA,dma,1800,2),'Unexpected DMA sync');events.append('dma-sync')
            elif name=='napi_build_skb':
                need((a,b)==(PAGE,2120) and last_skb is None,'Wrong skb allocator input')
                last_skb=reg(30);u.reg_write(A[0],SKB);u.reg_write(A[1],PAGE)
                u.reg_write(PC,s['rx_skb'][0]);events.append('allocate-skb');return
            elif name=='regmap_write':
                need((a,b,k)==(REGMAP,0x30d18c+16*group,tail) and rd(u,entry,8)==0 and rd(u,q+44,2)==tail,
                     'Unexpected RX consumer index');events.append('consumer')
            elif name=='skb_pull':
                u.reg_write(PC,KP);return
            elif name=='ieee80211_rx_list':
                need(s['mt76_rx_complete'][0]<=prev<sum(s['mt76_rx_complete']) and reg(30)==prev+4 and
                     (rd(u,prev)&0xfc000000)==0x94000000 and (a,b,k)==(HW,0,SKB) and
                     STACK<=d<STACK+0x8000 and rd(u,d,8)==rd(u,d+8,8)==d and
                     rd(u,SKB+200,8)==PAGE+32 and rd(u,SKB+112)==64 and rd(u,SKB+184)==96 and
                     bytes(u.mem_read(PAGE+32,64))==ethernet,'Wrong mac80211 boundary or bytes')
                events.append(name);endpt=(a,b,k);stop=name;u.emu_stop();return
            elif name=='sk_skb_reason_drop':
                need(mode=='down' and (a,b,k)==(0,SKB,2) and rd(u,SKB+112)==96,'Unexpected skb retirement')
                stop=name;events.append(name);u.emu_stop();return
            else:raise ValueError('Unmodeled Linux RX service: '+str((name,hex(prev),[hex(x) for x in (a,b,k,d)],events)))
            u.reg_write(A[0],out);u.reg_write(PC,reg(30))
        contract=u.hook_add(UC_HOOK_CODE,trace)
        u.hook_add(UC_HOOK_MEM_READ,read,begin=RING,end=RING+0x3000-1)
        registers(s['mt76_npu_rx_poll'][0],[napi,1])
        try:u.emu_start(s['mt76_npu_rx_poll'][0],l.END,count=40000)
        except UcError as exc:raise ValueError(f'Linux guest at {u.reg_read(PC):#x}, last={last:#x}, events={events}, services={svc}') from exc
        need(stop is not None and bytes(u.mem_read(desc,24))==slot and bytes(u.mem_read(PAGE,100))==page,
             'Fixture changed shared RX inputs or failed to reach a frontier: '+str(events))
        u.hook_del(contract)
        if mode=='empty':
            need(stop=='mt76_npu_fill_rx_queue' and reads==[0] and not svc and rd(u,q+44,2)==head and
                 rd(u,entry,8)==PAGE and rd(u,q+52)==1,'Empty queue made progress')
        else:
            need(reads==[0,4] and rd(u,q+44,2)==tail and rd(u,entry,8)==0 and rd(u,q+52)==0 and
                 [k for k in events if k in ('read-owner','dmb oshld','read-info','dma-sync','allocate-skb','consumer',
                  'mt7996_queue_rx_skb')]==['read-owner','dmb oshld','read-info','dma-sync','allocate-skb','consumer',
                  'mt7996_queue_rx_skb'],'Wrong core handoff order')
        status=None
        if mode=='normal':
            status=[guest(s['rx_observe'][0],[SKB,k]) for k in range(4)]
            need(endpt==(HW,0,SKB) and status==[1,2412,0,64] and all(k in events for k in
                 ('mt7996_mac_fill_rx','Linux skb_pull','mt76_rx','mt76_rx_poll_complete','mt76_rx_complete')),
                 'Missing real decode or RX status: '+str((events,status)))
        elif mode=='naked':need(stop=='mt7996_mac_add_txs' and 'mt76_rx' not in events,'Bare frame decoded as data')
        elif mode=='down':need(stop=='sk_skb_reason_drop' and 'mt7996_mac_fill_rx' in events and 'mt76_rx' not in events and
                               not endpt,'Down radio delivered')
        return dict(mode=mode,group=group,head=head,descriptor=digest(slot),page=digest(page),events=events,
                    frontier=stop,services=svc,status=status,native_entries=seen_pc,irq_injected=False)

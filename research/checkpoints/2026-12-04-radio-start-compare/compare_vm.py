"""Observe normal stock radio setup with a bounded PCI and MCU transport model."""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct
import tempfile

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ
from unicorn import arm64_const as arm

from cohorts import BASES, END, SERV, digest, inputs, link, need

A = [getattr(arm, 'UC_ARM64_REG_X'+str(i)) for i in range(31)]
PC, SP = arm.UC_ARM64_REG_PC, arm.UC_ARM64_REG_SP
MT, HW, WIPHY, TASK, STACK = 0x40000000, 0x41000000, 0x41002000, 0x41005000, 0x41010000
TOP = STACK+0xf000
DEV = (0x42000000, 0x42002000)
EP = tuple(d+0xc8 for d in DEV)
BUS = (0x42004000, 0x42005000)
IDS = (0x42006000, 0x42007000)
MAP = (0x42008000, 0x42009000)
BAR = (0x20000000, 0x21000000)
RECOG, READY = 0xd7090, 0xe00f0
CODE = 0x13010000
CLEANUP = CODE


class Compare:
    def __init__(self, label, topology, elfs, hooks, files):
        self.label, self.topology, self.files = label, topology, files
        self.u = u = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.sym = {}
        for elf in elfs:
            with elf.open('rb') as f:
                e = ELFFile(f); pages = {}
                loads = [s for s in e.iter_segments() if s['p_type'] == 'PT_LOAD' and s['p_memsz']]
                for s in loads:
                    a, z, fl = s['p_vaddr'], s['p_vaddr']+s['p_memsz'], s['p_flags']
                    for p in range(a & ~4095, (z+4095) & ~4095, 4096):
                        pages[p] = pages.get(p,0) | ((fl&4)>>2) | (fl&2) | ((fl&1)<<2)
                for a, perm in pages.items():
                    u.mem_map(a, 4096, perm)
                for s in loads:
                    if s['p_filesz']: u.mem_write(s['p_vaddr'], s.data())
                self.sym.update({s.name:(s['st_value'],s['st_size']) for s in e.get_section_by_name('.symtab').iter_symbols()
                                 if s.name and isinstance(s['st_shndx'],int) and s['st_info']['type'] in ('STT_FUNC','STT_OBJECT')})
        for a,n in ((SERV,65536),(END,4096),(CODE,4096),(MT,65536),(HW,32768),(STACK,65536),
                    (DEV[0],65536),(BAR[0],1<<20),(BAR[1],1<<20)):
            u.mem_map(a,n,7 if a in (SERV,END,CODE) else 3)
        self.heap = 0x50000000
        self.calls, self.mutex = Counter(), []
        self.events, self.controls, self.lookups, self.release, self.polls = [], [], [], [], []
        self.payloads, self.packets = [], []
        self.pci, self.recognition, self.access = [], [], []
        self.reader=[]
        self.file, self.hif, self.link, self.phase = None, None, None, 'setup'
        self.issued, self.sleeps, self.version = 0, 0, []
        self.qops, self.fwdl = self.alloc(128), self.alloc(128)
        u.reg_write(arm.UC_ARM64_REG_SP_EL0,TASK)
        self.put(HW+96, MT, 8); self.put(HW+80,WIPHY,8)
        for i in range(2):
            for a,v,n in ((DEV[i]+16,BUS[i],8),(DEV[i]+60,0x14c3,2),(DEV[i]+62,0x7990+i,2),
                          (DEV[i]+916,47+i,4),(DEV[i]+920,BAR[i],8),(DEV[i]+928,BAR[i]+0xfffff,8),
                          (DEV[i]+944,0x200,8),(BUS[i]+216,1,1),(BUS[i]+220,2*i,4),(IDS[i],0x14c3,4),
                          (IDS[i]+4,0x7990+i,4),(MAP[i],BAR[i],8),(EP[i]+80,IDS[i]+128,8)):
                self.put(a,v,n)
            u.mem_write(IDS[i]+128, ('pci-test-%d'%i).encode()+b'\0')
        self.put(BAR[0]+READY,1)
        names = {a:n for n,a in hooks.items()}
        def service(cpu, pc, width, _):
            self.ret(self.kernel(names[pc], self.args(7)))
        u.hook_add(UC_HOOK_CODE,service,begin=SERV,end=SERV+65535)
        def clean(*_):
            need(self.args(3) == [MT,self.fwdl,0] and self.events and self.events[-1][0] & 255 == 0xee,
                 'FWDL cleanup does not follow data')
            self.issued += 1
            self.ret(0)
        u.hook_add(UC_HOOK_CODE,clean,begin=CLEANUP,end=CLEANUP)
        def enqueue(*_):
            a,q,skb,sta=self.args(4)
            cmd,wait,size,_=self.events[len(self.packets)]
            need(self.phase=='serialize' and a==MT and skb==self.skb and not sta and
                 q==(self.fwdl if cmd==0xee else self.wm),'Wrong selected radio queue')
            length=self.rd(skb+112);ptr=self.rd(skb+200,8)
            need(length==size+(0 if cmd==0xee else 64),'Wrong native TX descriptor size')
            self.packets.append([cmd,wait,length,digest(bytes(u.mem_read(ptr,length)))])
            self.ret(0)
        u.hook_add(UC_HOOK_CODE,enqueue,begin=CODE+16,end=CODE+16)
        def recognize(cpu, access, addr, width, value, _):
            need(self.phase == 'primary' and width == 4 and value == 0x80000001, 'Unexpected PCI recognition write')
            self.recognition.append(['primary-write',value])
            if topology == 'paired':
                self.put(BAR[1]+RECOG,value)
        u.hook_add(UC_HOOK_MEM_WRITE,recognize,begin=BAR[0]+RECOG,end=BAR[0]+RECOG+3)
        def secondary(cpu, access, addr, width, val, _):
            self.recognition.append(['companion-read',self.rd(addr,width)])
        u.hook_add(UC_HOOK_MEM_READ,secondary,begin=BAR[1]+RECOG,end=BAR[1]+RECOG+3)
        def mmio(cpu, op, addr, width, val, _):
            if self.phase != 'radio': return
            n = addr-BAR[0]
            if n in (0xe0010,0xe0014,0xe0020,0xe0024,READY):
                need(width == 4 and not (n == READY and op != UC_MEM_READ), 'Unexpected radio-state access')
                self.access.append(['read' if op == UC_MEM_READ else 'write', n, self.rd(addr) if op == UC_MEM_READ else val])
        u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,mmio,begin=BAR[0],end=BAR[0]+0xfffff)
        self.watch('mt76_npu_init', self.provider)
        self.watch('____mt76_poll_msec', self.poll)
        self.watch('mt76_mcu_send_and_get_msg', self.transmit)
        self.watch('mt76_connac_mcu_start_firmware', lambda *_: self.controls.append(['start', *self.args(3)[1:]]))
        self.watch('mt76_connac_mcu_init_download', lambda *_: self.controls.append(['region', *self.args(4)[1:]]))
        for fn in ('mt7996_rr','mt76_mmio_rr'):
            def observe(*_,fn=fn):
                if self.phase=='radio' and self.args(2)==[MT,READY]:
                    self.reader.append(fn)
            self.watch(fn,observe)

    def rd(self,a,n=4): return int.from_bytes(self.u.mem_read(a,n),'little')
    def put(self,a,v,n=4): self.u.mem_write(a,int(v).to_bytes(n,'little'))
    def args(self,n): return [self.u.reg_read(r) for r in A[:n]]
    def text(self,a): return bytes(self.u.mem_read(a,128)).split(b'\0',1)[0].decode('ascii')
    def ret(self,v):
        self.u.reg_write(A[0],v & ((1<<64)-1)); self.u.reg_write(PC,self.u.reg_read(A[30]))
    def alloc(self,n):
        size = (n+4095)&~4095
        need(0 < n <= 4<<20 and self.heap+size < 0x58000000, 'Invalid kernel service allocation')
        a = self.heap; self.heap += size+4096
        self.u.mem_map(a,size,3); return a
    def watch(self,name,callback):
        a=self.sym[name][0]; self.u.hook_add(UC_HOOK_CODE,callback,begin=a,end=a)
    def where(self,pc):
        return next((n+'+'+hex(pc-a) for n,(a,size) in self.sym.items() if a<=pc<a+size),hex(pc))

    def kernel(self,n,v):
        a,b,c,d,e,f,k=v; u=self.u
        self.calls[n]+=1
        if n in ('pcim_enable_device','pcim_iomap_regions','pci_set_master','pcim_iomap_table'):
            i=DEV.index(a)
            if n=='pcim_iomap_table': return MAP[i]
            if n=='pcim_iomap_regions': need(b==1 and c==IDS[i]+128,'Unexpected PCI region')
            self.pci.append([n,i]); return 0
        if n in ('dma_set_mask','dma_set_coherent_mask'):
            need(a in EP and b in ((1<<36)-1,(1<<32)-1),'Wrong DMA mask'); return 0
        if n=='pcie_capability_read_word':
            need(a in DEV and b==16,'Unexpected PCI capability');self.put(c,0,2);return 0
        if n=='devm_kmalloc':
            need(a==EP[1] and self.phase=='supplier' and self.hif is None and 32<=b<=128,'Wrong HIF allocation')
            self.hif=self.alloc(b);return self.hif
        if n=='pcie_bandwidth_available':
            need(a==DEV[1] and not b and self.hif<=c<self.hif+64 and self.hif<=d<self.hif+64,'Wrong HIF metadata')
            self.put(c,0x15);self.put(d,1);return 4000
        if n=='pci_get_device':
            need(a==0x14c3 and not c and b in (0x7991,0x799a,0x799b),'Unexpected companion ID')
            return DEV[1] if b==0x7991 and self.topology!='single' else 0
        if n=='pci_dev_present':
            need(self.rd(a)==0x14c3 and self.rd(a+4)==0x7991,'Wrong companion ID table')
            return int(self.topology!='single')
        if n=='get_device':
            need(a==EP[1] and self.topology=='paired','Wrong matched supplier')
            self.pci.append([n,1]);return a
        if n=='device_link_add':
            need((a,b,c)==(EP[0],EP[1],2) and self.link is None,'Unexpected managed link')
            self.link=self.alloc(1024);self.put(self.link+760,2);self.pci.append([n,1]);return self.link
        if n=='try_module_get':
            need(self.phase=='primary' and a,'Unexpected module pin');return 1
        if n in ('mutex_lock','mutex_unlock'):
            if n=='mutex_lock':
                need(a not in self.mutex,'Recursive mutex');self.mutex.append(a)
            else: need(self.mutex and self.mutex.pop()==a,'Unbalanced mutex')
            return 0
        if n=='ieee80211_alloc_hw_nm':
            need(32768<a<=65536 and b and not c,'Wrong wireless allocation')
            return HW
        if n=='devm_kmemdup':
            need(a==EP[0] and 16<=c<=256,'Wrong bus table clone')
            dest=self.alloc(c);u.mem_write(dest,bytes(u.mem_read(b,c)));return dest
        if n=='alloc_workqueue_noprof': return self.alloc(512)
        if n in ('__mutex_init','__init_waitqueue_head','timer_init_key','tasklet_setup','disable_work',
                 '_dev_info','_dev_notice','_dev_warn'): return 0
        if n=='_dev_err':
            need(a==EP[0] and self.text(b)=='Timeout for initializing firmware\n','Unexpected radio error')
            return 0
        if n=='msleep':
            need(self.phase=='primary' and a==20,'Unexpected reset sleep');return 0
        if n=='usleep_range_state':
            need(self.phase=='radio' and self.polls[-1]==[READY,7,7,1000,10] and (a,b,c)==(10000,20000,2)
                 and self.access[-1]==['read',READY,1], 'Unexpected kernel sleep')
            self.sleeps+=1;return 0
        if n=='__local_bh_enable_ip':
            need(b==512 and self.rd(TASK+16)==512,'Wrong local BH nesting')
            self.put(TASK+16,0);return 0
        if n=='request_firmware':
            name=self.text(b);need(c==EP[0] and name in self.files and self.file is None,'Wrong radio file')
            data=self.files[name];base=self.alloc(len(data));u.mem_write(base,data)
            u.mem_protect(base,(len(data)+4095)&~4095,1)
            record=self.alloc(32)
            self.put(record,len(data),8);self.put(record+8,base,8);self.put(a,record,8)
            self.file=(name,record,base,len(data));self.lookups.append(name);return 0
        if n=='release_firmware':
            need(self.file and a==self.file[1],'Not releasing selected file')
            name,rec,addr,size=self.file;u.mem_unmap(rec,4096);u.mem_unmap(addr,(size+4095)&~4095)
            self.release.append(name);self.file=None;return 0
        if n=='snprintf':
            need(self.file and a==WIPHY+193 and b==32 and self.text(c)=='%.10s-%.15s','Unexpected version store')
            value=bytes(u.mem_read(d,10)).split(b'\0')[0]+b'-'+bytes(u.mem_read(e,15)).split(b'\0')[0]
            u.mem_write(a,value+b'\0');self.version.append(value.decode('ascii'));return len(value)
        if n=='skb_push':
            need(self.phase=='serialize' and a==self.skb and b==64 and self.rd(a+200,8)==self.packet_data+64,
                 'Unexpected radio header reservation')
            self.put(a+112,self.rd(a+112)+b);self.put(a+200,self.packet_data,8);return self.packet_data
        if n in ('memcpy','memmove','memset','memcmp'):
            need(c<=4<<20,'Unexpected kernel copy')
            if n=='memcmp': return int(bytes(u.mem_read(a,c))!=bytes(u.mem_read(b,c)))
            if c:u.mem_write(a,bytes([b&255])*c if n=='memset' else bytes(u.mem_read(b,c)))
            return a
        raise ValueError(n+' from '+self.where(u.reg_read(A[30])-4)+' args '+str([hex(x) for x in v[:5]]))

    def provider(self,*_):
        need(self.phase=='primary' and self.args(2)==[MT,BAR[0]] and not self.mutex,'Wrong provider boundary')
        self.provider_args=self.args(3 if self.label=='old' else 4)
        need(self.provider_args==([MT,BAR[0],2] if self.label=='old' else [MT,BAR[0],1<<20,2]),
             'Wrong primary provider ABI')
        self.u.emu_stop()

    def poll(self,*_):
        if self.phase!='radio':return
        a,*rest=self.args(6);need(a==MT,'Unexpected poll owner');self.polls.append(rest)

    def transmit(self,*_):
        a,cmd,ptr,size,wait,reply=self.args(6)
        need(self.phase=='radio' and a==MT and not reply and wait in (0,1) and 0<size<=4096,
             'Unexpected transport arguments')
        value=bytes(self.u.mem_read(ptr,size));self.events.append([cmd,bool(wait),size,digest(value)])
        self.payloads.append(value)
        if cmd&255==0xee:
            need(self.file and self.file[2]<=ptr and ptr+size<=self.file[2]+self.file[3] and not wait,
                 'Scatter is not from an open stock file')
            rc=0
        else:
            need(cmd&255 in (1,2,5,7,16) and wait and size in (4,8,12),'Unexpected radio control '+str((cmd,size)))
            self.controls.append(['command',cmd,*struct.unpack('<'+'I'*(size//4),value)])
            rc=(2 if int.from_bytes(value,'little')==1 else 3) if cmd&255==16 else 0
        self.ret(rc)

    def call(self,name,args):
        u=self.u;u.reg_write(SP,TOP);u.reg_write(A[30],END)
        for reg,v in zip(A,args):u.reg_write(reg,v)
        try:u.emu_start(self.sym[name][0],END,count=14000000)
        except Exception:
            print(self.label,self.topology,self.phase,'PC',self.where(u.reg_read(PC)),'LR',self.where(u.reg_read(A[30])-4),
                  'last polls',self.polls[-2:],'events',len(self.events),'lookups',self.lookups,flush=True)
            raise
        return u.reg_read(A[0]) & 0xffffffff

    def run(self):
        if self.topology!='single':
            self.phase='supplier'
            if self.label=='current':
                # .data+0xa8 in the checked comparison is hif_driver (.data+0x40) + 0x68.
                self.put(EP[1]+104,self.sym['mt7996_hif_driver'][0]+0x68,8)
            need(self.call('mt7996_pci_probe',[DEV[1],IDS[1]])==0 and self.u.reg_read(PC)==END and
                 self.hif and self.rd(EP[1]+120,8)==self.hif, 'Secondary probe did not bind its own HIF')
        self.phase='primary';self.call('mt7996_pci_probe',[DEV[0],IDS[0]])
        need(self.u.reg_read(PC)==self.sym['mt76_npu_init'][0], 'Primary did not reach native provider handoff')
        # Start an isolated differential MCU call on this driver's selected object.
        # Queue cleanup and send/receive are recorders, not a PCI continuation or DMA simulation.
        ofs,qofs=(15984,13288) if self.label=='old' else (16104,13408)
        self.put(MT+ofs,self.qops,8);self.put(MT+qofs,self.fwdl,8);self.put(self.qops+48,CLEANUP,8)
        self.phase='radio';rc=self.call('mt7996_mcu_init',[MT])
        need(rc==0xfffffffb and self.u.reg_read(PC)==END and self.u.reg_read(SP)==TOP and not self.mutex,
             'Native not-ready MCU call did not return -EIO')
        # The joined PCI run checks actual submissions. Here replay only the fixed stock requests through
        # each module's packetizer, with identical zeroed skb headroom and a recording queue backend.
        self.phase='serialize';self.wm,self.skb,self.packet_data,seq=[self.alloc(n) for n in (128,320,8192,4)]
        self.put(MT+qofs-16,self.wm,8);self.put(self.qops+24,CODE+16,8)
        for i,((cmd,wait,size,_),value) in enumerate(zip(self.events,self.payloads,strict=True)):
            self.u.mem_write(self.packet_data,bytes(64)+value)
            self.put(self.skb+112,size);self.put(self.skb+200,self.packet_data+64,8);self.put(seq,0)
            need(self.call('mt7996_mcu_send_message',[MT,self.skb,cmd,seq if wait else 0])==0
                 and len(self.packets)==i+1 and self.rd(seq)==(i%15+1 if wait else 0),
                 'Did not serialize the selected command in order')
        return dict(cohort=self.label,topology=self.topology,pci=self.pci,recognition=self.recognition,
                    provider_args=self.provider_args,lookups=self.lookups,released=self.release,versions=self.version,
                    polls=self.polls,access=self.access,ready_reader=self.reader,
                    commands=self.events,controls=self.controls,packets=self.packets,
                    cleanups=self.issued,sleeps=self.sleeps,rc=-5,hardware=False)


def run(out):
    cohorts,files=inputs()
    doc={}
    with tempfile.TemporaryDirectory() as temp:
        for label,modules in cohorts.items():
            target=Path(temp)/label;target.mkdir()
            elfs,hooks=link(target,modules)
            for topology in ('single','unmatched','paired'):
                row=Compare(label,topology,elfs,hooks,files).run()
                doc[label+'-'+topology]=row
                print(label,topology,len(row['commands']),row['polls'],flush=True)
    with out.open('x') as f:json.dump(doc,f,separators=(',',':'))


if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('out',type=Path);run(ap.parse_args().out)

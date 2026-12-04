"""Execute the checked cold IRQ, mailbox, lease gate and native registered callback."""
from collections import Counter
import ctypes as C
from hashlib import sha256
import json
import runpy
from pathlib import Path
import subprocess
import tempfile
import time
import unicorn
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_INVALID,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE
from unicorn import riscv_const as rr
import constructor as c
from emulation_layout import HEAP,HEAP_BYTES,SRAM,SRAM_BYTES
from test_native_wifi_boot import L2,L2_BYTES
from test_firmware_memory_layout import STACK_TOPS

PAGE=4096


class Sample(C.Structure):
    _fields_=[('count',C.c_uint64),('first',C.c_uint32),('last',C.c_uint32)]

class Site(C.Structure):
    _fields_=[('hits',C.c_uint64),('pc',C.c_uint32),('hook',C.c_size_t)]

class Bounds(C.Structure):
    _fields_=[(n,C.c_uint32) for n in ('event','check','packet','temp','skb','stack_lo','stack_hi')]

class ScanStats(C.Structure):
    _fields_=[(n,C.c_uint64) for n in ('attempted','native','translated','fallback','words','misses')]+[
              ('bad',C.c_uint32),('pending',C.c_uint32)]

class Geometry(C.Structure):
    _fields_=[(n,C.c_uint64) for n in ('native','translated','refused')]+[(n,C.c_uint32) for n in ('pending','expected','sp','ra')]


class Registers(C.Structure):
    _fields_=[('hooks',C.c_size_t*2),('values',(Sample*2)*4),('digest',C.c_uint64),('bad',C.c_uint32),('width',C.c_uint32)]

class Port(C.Structure):
    _fields_=[('addr',C.c_uint32),('mode',C.c_uint32),('rw',Sample*2)]

class DevicePage(C.Structure):
    _fields_=[('owner',C.c_void_p),('base',C.c_uint32),('active',C.c_uint32),('words',C.c_uint32*1024)]

class Device(C.Structure):
    _fields_=[('ports',Port*32),('pages',DevicePage*5),('count',C.c_uint32),('bad',C.c_uint32),
              ('width',C.c_uint32),('digest',C.c_uint64)]


def registers(src,folder):
    lib=Path(unicorn.__file__).resolve().parent;so=folder/'registers.so'
    subprocess.run(['cc','-std=c11','-O2','-Wall','-Wextra','-Werror','-fPIC','-shared','-I'+str(lib/'include'),
                    src,'-L'+str(lib/'lib'),'-l:libunicorn.so.2','-o',so],check=True,timeout=45)
    dll=C.CDLL(str(so))
    for fn in (dll.start_register_watch,dll.end_register_watch):
        fn.argtypes=[C.c_void_p,C.POINTER(Registers)];fn.restype=C.c_int
    for fn in (dll.map_devices,dll.unmap_devices):
        fn.argtypes=[C.c_void_p,C.POINTER(Device)];fn.restype=C.c_int
    for fn in (dll.watch_entry,dll.unwatch_entry):
        fn.argtypes=[C.c_void_p,C.POINTER(Site)];fn.restype=C.c_int
    return dll


def protections(regions,spans):
    pages={}
    for a,z,mode in spans:
        if not (0<=a<z<=1<<32 and 0<mode<8):raise ValueError('Invalid guest range')
        for p in range(a>>12,((z-1)>>12)+1):pages[p]=pages.get(p,0)|mode
    changes=[]
    for a,end,old in regions:
        lo=a;mode=old & pages.get(a>>12,0)
        for p in range(a+PAGE,end+2,PAGE):
            nxt=(old & pages.get(p>>12,0)) if p<=end else None
            if nxt!=mode:
                if old!=mode:changes.append((lo,p-lo,old,mode))
                lo,mode=p,nxt
    return changes


class ColdScope:
    def __init__(self,s,src):
        self.s=s;self.mem=s.mem;self.u=s.rv;self.hooks=s.h.obs.hooks
        self.original=self.mem.run;self.raw,self.data=c._dma.published()
        self.manifest=json.loads(c.g.j.checked(c._dma.PAIR/'logical/checked-pair/manifest.json',c._dma.MANIFEST))
        self.stats=[];self.command=None
        self.endpoint=runpy.run_path(str(src.parent/'pci_window.py'))['Endpoint']
        self.bound_bar=None
        self.receiver=self.mem.rv.symbols['npu_emulation_cold_mailbox']
        desc=self.manifest['components']['cold-txdone'];p=Path(desc['path'])
        c.g.j.checked(p,desc['sha256'])
        with p.open('rb') as fd:
            sym,=c.l.ELFFile(fd).get_section_by_name('.symtab').get_symbol_by_name('npu_emulation_desc10_state')
            self.done=sym['st_value']
        groups={'cold-txdone':('npu_cold_txdone_memory_live','npu_emulation_desc10_read'),
                'cold-pcie-tail':('npu_emulation_pcie_tail_state','npu_emulation_pcie_tail_callback',
                                    'npu_emulation_pcie_tail_reserve','npu_emulation_pcie_tail_publish'),
                'cold-inode':('npu_emulation_inode_state','npu_emulation_inode_callback',
                              'npu_emulation_inode_reserve','npu_emulation_inode_publish')}
        self.sites={};self.states={}
        for component,names in groups.items():
            entry=self.manifest['components'][component];path=Path(entry['path']);c.g.j.checked(path,entry['sha256'])
            with path.open('rb') as fd:
                tab=c.l.ELFFile(fd).get_section_by_name('.symtab')
                for name in names:
                    sym,=tab.get_symbol_by_name(name);a=sym['st_value']
                    c.need(a and isinstance(sym['st_shndx'],int),'Unbound observation '+name)
                    (self.states if name.endswith('_state') else self.sites)[name]=a
        self.tmp=tempfile.TemporaryDirectory();self.lib=registers(src,Path(self.tmp.name))
        self.scan=None;self.math=False;self.extended=(s.out.parents[1]/'budget.json').is_file()
        if s.profile=='packet-scan':
            d=json.loads((src.parent/'scan-build.json').read_bytes());so=src.parent/'scan.so'
            c.need(d['selected_desc10']==desc['sha256'] and sha256(so.read_bytes()).hexdigest()==d['library'] and
                   d['body']=='8650df75aaae1dd54d4442f3ef2280b1d5e4b391e6da5944ab0c4135aa5c25e3' and
                   self.done==0x840d8674 and self.sites['npu_emulation_desc10_read']==0x840d5124,
                   'Translated loop does not match selected RV32 binary')
            self.scan=C.CDLL(str(so))
            self.scan.start_scan.argtypes=[C.c_void_p,C.POINTER(Bounds)];self.scan.start_scan.restype=C.c_void_p
            self.scan.scan_stats.argtypes=[C.c_void_p,C.POINTER(ScanStats)];self.scan.scan_stats.restype=None
            self.scan.end_scan.argtypes=[C.c_void_p,C.c_void_p];self.scan.end_scan.restype=C.c_int
            if 'geometry' in d:
                c.need(self.manifest['components']['base']['sha256']==d['base'] and
                       d['source']['cold-tx-buffer.c']=='2657742489291bcc24f3434f7dfe3745b43fb7327b3679c9796767087914ba18',
                       'Geometry predicate does not match selected base')
                self.math=True
                self.scan.watch_geometry.argtypes=[C.c_void_p,C.c_void_p];self.scan.watch_geometry.restype=C.c_int
                self.scan.geometry_stats.argtypes=[C.c_void_p,C.POINTER(Geometry)];self.scan.geometry_stats.restype=None
        c.need(not self.mem.done_tracking and self.mem.hart==0 and
               self.u.reg_read(rr.UC_RISCV_REG_MHARTID)==0 and
               bytes(self.u.mem_read(0x84004212,6))==bytes.fromhex('732540f18280'),'Wrong native hart-ID instruction')
        for addr in (0x1fc08030,0x1fc08034,0x1fc48030,0x1fc48034):
            c.need(all(self.mem.register_model(addr,v)=='Original TX setup register read/write storage; no DMA proof'
                       for v in (False,True)),'Changed storage-only CSR model')
        self.rom=[(0x84000000,0x84000000+122336,5)]
        self.sections=[]
        for v in self.manifest['sections']:
            a,z=v['start'],v['end'];flags=v['flags']
            mode=5 if flags&4 else 3 if flags&1 and v['component']!='rro-wire' else 1
            self.sections.append((a,z,mode))
            if not flags&1:self.rom.append((a,z,mode))
        self.verify_rom()
        self.ports={a:1 for a in (0x1ec03048,0x1ec0304c,0x1ec03050,0x1ec03070,0x1ec0c030,0x1ec0c034)}
        self.ports.update({a:2 for a in (0x1ec031c8,0x1ec031cc,0x1ec031d0,0x1ec031f0,0x1ec03248,
                                          0x1ec0324c,0x1ec03250,0x1ec03270,0x0c200004)})
        self.ports.update({a:3 for a in (0x1ec0c000,0x1ec0c03c,0x1fc08030,0x1fc08034,0x1fc48030,0x1fc48034)})
        for a,mode in self.ports.items():
            c.need(all(self.mem.register_model(a,bool(i)) for i in (0,1) if mode&(1<<i)),'Unreviewed register '+hex(a))

    def verify_rom(self):
        for a,z,_ in self.rom:
            off=a-0x84000000
            c.need(bytes(self.u.mem_read(a,z-a))==self.raw[off:off+z-a],'Cold callback code or read-only data differs')

    def run(self,pc,stops):
        cmd=self.command
        if not cmd or pc!=c.st.DISPATCH or stops:return self.original(pc,stops)
        header,api,val=cmd
        if header>>4==3:
            target={4:0x84010164,10:0x840101a6}.get(api)
            slot=0x3e900148+api*4
        else:
            target={1:0x8400fe34,14:0x8400ff34,0:0x8400fdc4,19:0x8400fc16,
                    21:0x8400fbca,22:0x8400fbb4,33:0x8400fdda,24:0x8400fc2c}.get(api)
            slot=0x3e900178+api*4
        if not target:return self.original(pc,stops)
        u,m=self.u,self.mem
        c.need(m.get32(slot)==target,'Unregistered cold target: '+str((cmd,hex(slot),hex(m.get32(slot)))))
        m.stops=set();m.stop=None;m.skip_once=None
        sp=u.reg_read(rr.UC_RISCV_REG_SP);ra=u.reg_read(rr.UC_RISCV_REG_RA);ms=u.reg_read(rr.UC_RISCV_REG_MSTATUS)
        ptr=c.g.alias(c.hc.DMA);stack=(STACK_TOPS[0]-0x4000,STACK_TOPS[0],3)
        c.need(ra==c.st.RV_END and sp==STACK_TOPS[0]-0x1000 and not ms&8 and u.reg_read(rr.UC_RISCV_REG_A0)==8 and
               c.g.words(bytes(u.mem_read(ptr,80)))[11:14]==tuple(cmd) and not m.get32(0x3e906104),
               'Not a live native cold mailbox: '+str((cmd,hex(ra),hex(sp),hex(ptr))))
        spans=[self.rom[0],*self.sections,stack,(HEAP,HEAP+HEAP_BYTES,3),(L2,L2+L2_BYTES,3),
               (SRAM,SRAM+SRAM_BYTES,3),(0x1ec03000,0x1ec04000,3),(0x1ec0c000,0x1ec0d000,3),(0x0c200000,0x0c200008,3),
               (ptr,ptr+80,3),(ra,ra+4,5),(0x1fc08030,0x1fc08038,3),(0x1fc48030,0x1fc48038,3)]
        plan=c.g.words(self.data[0x6300:0x6330])
        c.need(plan[2:4]==(0x90c00000,0xe000) and m.clear_count==0x7000,'Not the originally cleared native TX ID table')
        if cmd==(0x1a,1,512) or self.s.wire.pos>=333:
            ids=c.g.alias(plan[2]);spans.append((ids,ids+plan[3],3))
        # Only actual retained TX/event memory is used by the later setup callbacks.
        if api in (0,1,14,19,21,22,24):
            for _,dma,n in self.s.w.tx:
                a=c.g.alias(dma);spans.append((a,a+n,3))
            ev=next(row for row in self.s.w.rows if row['name']=='txfree0')
            a=c.g.alias(ev['dma']);spans.append((a,a+ev['n']*ev['stride'],3))
        pci=None
        if self.s.wire.pos>=334:
            if self.bound_bar is None:
                self.bound_bar=self.endpoint(self.s.u,u,c.rd(self.s.u,c.MT+self.s.f['bar'],8),
                    {r['name']:r for r in self.s.w.rows},self.mem.pcie_tail_model_pages)
            pci=self.bound_bar
            # These are exact-word MMIO accessors. Do not protect a replaced
            # RAM placeholder after mapping the endpoint to the same page.
            spans.extend((p,p+4096,7) for p in pci.pages)
        changes=protections(list(u.mem_regions()),spans)
        serial=self.s.wire.pos+1
        def journal(which,row):
            with (self.s.out/f'{which}-{serial}.jsonl').open('a') as fd:
                fd.write(json.dumps(row,separators=(',',':'))+'\n')
        traced={};acc=None;scanrow=None
        def scans():
            if not acc:return None
            st=ScanStats();self.scan.scan_stats(acc,C.byref(st))
            row={name:getattr(st,name) for name,_ in st._fields_}
            if self.math and serial>=338:
                g=Geometry();self.scan.geometry_stats(acc,C.byref(g));row['geometry']={n:getattr(g,n) for n in
                        ('native','translated','refused','pending')}
            c.need(not row['bad'] and row['words']==20998*row['translated'],'Translated loop disagrees: '+str(row))
            return row
        direct=[];applied=[];mm=Counter();platform=Counter();fault=[];entries=[];gates=[];receivers=[];start=time.monotonic()
        def receiver(cpu,site,n,_):
            c.need(cpu.reg_read(rr.UC_RISCV_REG_A0)==ptr and cpu.reg_read(rr.UC_RISCV_REG_A1)==80 and
                   cpu.reg_read(rr.UC_RISCV_REG_RA)==0x840447aa and not receivers,'Wrong receiver arguments')
            receivers.append(site)
        def entered(cpu,site,n,_):
            packet=cpu.reg_read(rr.UC_RISCV_REG_A0)
            c.need(stack[0]<=packet<stack[1]-8 and c.g.words(bytes(cpu.mem_read(packet,12)))==tuple(cmd) and
                   m.get32(0x3e906104)==1 and not entries,'Wrong native callback packet/lease: '+str(cmd))
            entries.append(site)
        def bad(vm,typ,a,n,v,_):
            fault.append((typ,hex(a),n,hex(vm.reg_read(rr.UC_RISCV_REG_PC))));return False
        def immutable(vm,typ,a,n,v,_):
            raise ValueError('Immutable guest bytes written: '+str((hex(a),n)))
        def model(name,cb):
            def watch(*args):
                platform[name]+=1;cb(*args)
            return watch
        txn=Device();watching=False
        for i,(a,mode) in enumerate(sorted(self.ports.items())):txn.ports[i].addr=a;txn.ports[i].mode=mode
        txn.count=len(self.ports)
        original_handles=list(self.hooks.handles);self.hooks.suspend()
        try:
            if pci:
                pci.attach(cmd)
                pci.observe=lambda kind,addr,val,old:journal('pci',dict(kind=kind,addr=addr,value=val,before=old,
                    pc=u.reg_read(rr.UC_RISCV_REG_PC),lease=m.get32(0x3e906104)))
            for a,n,old,new in changes:
                u.mem_protect(a,n,new);applied.append((a,n,old))
            direct.append(u.hook_add(UC_HOOK_MEM_INVALID,bad))
            direct.append(u.hook_add(UC_HOOK_CODE,receiver,begin=self.receiver,end=self.receiver))
            direct.append(u.hook_add(UC_HOOK_CODE,entered,begin=target,end=target))
            direct.append(u.hook_add(UC_HOOK_CODE,lambda _,a,*rest:gates.append(a),begin=0x84100004,end=0x84100004))
            c.need(self.lib.map_devices(u._uch,C.byref(txn))==0,'Cannot map modeled device pages');watching=True
            # Code and mutable ELF data occasionally share a page. The page union
            # must not permit a store into the immutable part.
            writable_pages={p for a,z,v in spans if v&2 for p in range(a>>12,((z-1)>>12)+1)}
            for a,z,v in self.rom:
                for p in range(a>>12,((z-1)>>12)+1):
                    if p in writable_pages:
                        left,right=max(a,p<<12),min(z,(p+1)<<12)
                        direct.append(u.hook_add(UC_HOOK_MEM_WRITE,immutable,begin=left,end=right-1))
            for _,args,kw in original_handles:
                cb=args[1];name=getattr(cb,'__name__','')
                left=kw.get('begin',args[3] if len(args)>3 else 1);right=kw.get('end',args[4] if len(args)>4 else 0)
                if args[0]==UC_HOOK_CODE and left==right and left!=0x84004212 and name in ('skip','extension_hart'):
                    direct.append(u.hook_add(UC_HOOK_CODE,model(name+'-'+hex(left),cb),begin=left,end=right))
            for site in (0x84004130,0x8400452a):
                direct.append(u.hook_add(UC_HOOK_CODE,model('platform-'+hex(site),m.skip),begin=site,end=site))
            if serial>=334:
                for name,a in self.sites.items():
                    site=Site(0,a,0)
                    c.need(self.lib.watch_entry(u._uch,C.byref(site))==0,'Could not bind native counter '+name)
                    traced[name]=site
                if self.scan:
                    ev=next(r for r in self.s.w.rows if r['name']=='txfree0')
                    b=Bounds(c.g.alias(ev['dma']),c.g.alias(plan[2]),plan[4],m.get32(0x3e901bc0),m.get32(0x3e901b84),*stack[:2])
                    c.need(ev['n']*ev['stride']>=8192 and ev['dma']==m.get32(self.done+64+116) and
                           plan[2]==m.get32(self.done+64+76) and plan[4]==m.get32(self.done+64+84),
                           'Not the retained TXDONE ring and boot plan')
                    acc=self.scan.start_scan(u._uch,C.byref(b));c.need(acc,'Cannot attach checked RAM comparator')
                    if self.math and serial>=338:c.need(self.scan.watch_geometry(u._uch,acc)==0,'Cannot bind geometry validator')
            u.ctl_flush_tb()
            if cmd==(0x1a,1,512):
                prior=None;stalled=0;history=[];at=pc
                for i in range(40):
                    u.emu_start(at,ra,timeout=15000000,count=0);at=u.reg_read(rr.UC_RISCV_REG_PC)
                    f=c.g.j.words(u,self.done,12)
                    hist=dict(pc=at,owner=f);history.append(hist)
                    (self.s.out/'txdone-progress.json').write_text(json.dumps(history)+'\n')
                    c.need(not f[2] and not txn.bad and not fault and f[4]<=25606 and f[7]<=512,
                           'TXDONE owner or register fault: '+str((f,txn.bad,fault)))
                    if at==ra:break
                    progress=(f[5],f[6],f[8],f[9])
                    c.need(prior is None or all(b>=a for a,b in zip(prior,progress)),'TXDONE state regressed')
                    stalled=stalled+1 if progress==prior else 0;prior=progress
                    c.need(stalled<3,'No native TXDONE progress: '+str(hist))
            elif traced:
                at=pc;last=None;stalls=0;owner_progress=None;owner_since=time.monotonic()
                for _ in range(330 if self.extended and serial==338 else 80):
                    u.emu_start(at,ra,timeout=10000000,count=0);at=u.reg_read(rr.UC_RISCV_REG_PC)
                    hits={name:s.hits for name,s in traced.items()}
                    owners={name:c.g.j.words(u,a,10) for name,a in self.states.items()}
                    scanrow=scans()
                    progress=(*hits.values(),*(v[8] for v in owners.values()),pci.reads if pci else 0,
                              scanrow['translated'] if scanrow else 0)
                    journal('tail',dict(pc=at,ms=round((time.monotonic()-start)*1000),hits=hits,owners=owners,
                        pci_reads=pci.reads if pci else 0,stores=pci.writes if pci else [],at_irq_return=at==ra,
                        callback=entries,gate=gates,receiver=receivers,scan=scanrow))
                    c.need(not txn.bad and not fault,'Device error in native readback')
                    if at==ra:break
                    if self.extended and serial==338:
                        # Reader activity alone must not authorize an extended
                        # run that repeatedly scans without publishing an effect.
                        cursor=tuple(owners['npu_emulation_inode_state'][7:9])
                        if cursor!=owner_progress:owner_progress=cursor;owner_since=time.monotonic()
                        c.need(time.monotonic()-owner_since<180,'No INODE effect progress for three minutes')
                    stalls=stalls+1 if progress==last else 0;last=progress
                    c.need(stalls<5,'No native reader, owner or endpoint progress')
            else:u.emu_start(pc,ra,timeout=120000000,count=0)
            final=u.reg_read(rr.UC_RISCV_REG_PC)
            c.need(final==ra and not txn.bad and u.reg_read(rr.UC_RISCV_REG_SP)==sp and u.reg_read(rr.UC_RISCV_REG_MSTATUS)==ms,
                   'Cold callback did not return: '+str((cmd,hex(final),hex(ra),hex(txn.bad),fault)))
        except BaseException as err:
            print('Cold scoped stop',cmd,'PC',hex(u.reg_read(rr.UC_RISCV_REG_PC)),'fault',fault,flush=True)
            raise
        finally:
            if acc:c.need(self.scan.end_scan(u._uch,acc)==0,'Cannot detach checked RAM comparator')
            for site in traced.values():
                c.need(self.lib.unwatch_entry(u._uch,C.byref(site))==0,'Could not remove native counter')
            if pci:pci.observe=None;pci.detach()
            if watching:
                c.need(self.lib.unmap_devices(u._uch,C.byref(txn))==0,'Cannot restore modeled device pages')
                for r in txn.ports[:txn.count]:
                    if r.addr==0x0c200004 and r.rw[1].count:m.plic_banks[m.hart][r.addr]=r.rw[1].last
            for handle in direct:u.hook_del(handle)
            for a,n,old in reversed(applied):u.mem_protect(a,n,old)
            self.hooks.restore()
            u.ctl_flush_tb()
        self.verify_rom()
        response=c.g.words(bytes(u.mem_read(ptr,80)))
        if scanrow:c.need(not scanrow['pending'] and scanrow['native']==1 and not scanrow['fallback'],
                          'Unqualified translated sweep: '+str(scanrow))
        c.need(receivers==[self.receiver] and gates==[0x84100004] and (response[14] or entries==[target]),
               'Missing receiver, LIVE gate or callback: '+str((receivers,gates,entries)))
        self.stats.append(dict(command=list(cmd),entry=target,callback_entries=entries,gates=gates,
             returned=int(u.reg_read(rr.UC_RISCV_REG_A0)),pci=pci.result(response[14]==0) if pci else None,scan=scanrow,
             ms=round((time.monotonic()-start)*1000),platform=dict(platform),
             csr=[[r.addr,j,v.count,v.first,v.last] for r in txn.ports[:txn.count] for j,v in enumerate(r.rw)
                  if r.addr>=0x1fc00000 and v.count],csr_digest=hex(txn.digest),
             mmio=[[r.addr,j,v.count] for r in txn.ports[:txn.count] for j,v in enumerate(r.rw)
                   if r.addr<0x1fc00000 and v.count]))
        return c.st.RV_END

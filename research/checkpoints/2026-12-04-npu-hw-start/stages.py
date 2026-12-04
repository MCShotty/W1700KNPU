"""Follow each real secondary queue and hardware command on the stopped constructed owner."""
import json
import os
import runpy
from hashlib import sha256
from pathlib import Path
import struct
import subprocess
import tempfile
import sys
import time
import traceback

import constructor as c
from bus import BAR,DMA_DEV,EP,HW
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE

MT,P,LIFE,l,g,hc,rd,put,need=c.MT,c.P,c.LIFE,c.l,c.g,c.hc,c.rd,c.put,c.need
OBJ='27c59a7956aeb2665e27ed93948a46c64f7acb2c35f41cd60e4cc038156364a9'


def write(path,obj):
    path.write_text(json.dumps(obj,sort_keys=True,indent=2)+'\n')


def install(h,trial,layout):
    obj=trial/'radio.o';need(sha256(obj.read_bytes()).hexdigest()==layout['object_sha256']==OBJ,'Changed queue unit')
    with tempfile.TemporaryDirectory() as t:
        folder=Path(t);mods,_,_=c.st.selected(False,None)
        _,kernel,_=c._dma.make(folder,mods)
        allowed={'delayed_work_timer_fn','mt76_alloc_radio_phy','mt7996_init_tx_queues','mt7996_mac_work','timer_init_key'}
        need(set(layout['imports'])==allowed,'Unexpected queue unit imports')
        defs={k:h.sym[k][0] if k in h.sym else kernel[k] for k in sorted(allowed)}
        elf=folder/'radio.elf'
        subprocess.run(['aarch64-linux-gnu-ld','--no-relax','-Ttext=0x17600000','-e','w1700k_phy_queue',
                        *['--defsym='+k+'='+hex(v) for k,v in defs.items()],'-o',elf,obj],check=True,timeout=40)
        with elf.open('rb') as f:
            e=l.ELFFile(f);entry=e['e_entry'];sections=[s for s in e.iter_sections() if s['sh_flags']&2 and s['sh_size']]
            pages={i for s in sections for i in range(s['sh_addr']>>12,((s['sh_addr']+s['sh_size']-1)>>12)+1)}
            for p in sorted(pages):
                need(0x17600<=p<0x17700,'Misplaced unit section');h.u.mem_map(p<<12,4096,5)
            for s in sections:h.u.mem_write(s['sh_addr'],s.data())
    return entry


class Start:
    def __init__(self,h,w,wire,out,trial):
        self.h,self.w,self.u,self.wire,self.out,self.trial=h,w,h.u,wire,out,trial
        self.mem=wire.peer.h;self.rv=self.mem.cpu
        layout=json.loads((trial/'layout.json').read_bytes());self.f=layout['fields']
        self.entry=install(h,trial,layout);self.sp=h.alloc(65536)+0xf000
        settings=json.loads((trial/'profile.json').read_bytes());self.profile=settings['profile']
        self.phys=[];self.irqs=[];self.calls=[];self.rpcs=[];self.desc_writes=[];self.fns=[];self.napi=[]
        self.stage=None;self.orig_external=w.external;self.original_wire=wire.wire
        self.fast=None
        if self.profile in ('traffic','packet','packet-scan'):
            extra={'packet_lane.py','kernel.elf','packet.elf','packet-layout.json'} if self.profile.startswith('packet') else set()
            if self.profile=='packet-scan':extra.update(('scan.so','scan-build.json'))
            need(set(settings['extra'])=={'cold_scope.py','fast_regs.c','pci_window.py'}|extra,'Missing frozen observation inputs')
            for name,pin in settings['extra'].items():
                b=(trial/name).read_bytes();need(sha256(b).hexdigest()==pin,'Changed cold observer input')
                (out/name).write_bytes(b)
            self.fast=runpy.run_path(str(out/'cold_scope.py'))['ColdScope'](self,out/'fast_regs.c')
            self.mem.run=self.fast.run
        w.external=self.external;wire.wire=self.rpc
        self.oldreg=h.reg
        self.instrument()

    def hook(self,name,cb):
        a=self.h.sym[name][0]
        return self.u.hook_add(UC_HOOK_CODE,lambda *_:cb(),begin=a,end=a)

    def instrument(self):
        h,w,u=self.h,self.w,self.u
        # The boot observer names only the four initial TX/MCU queues. Replace
        # its two ARM bookkeeping callbacks, never guest code or guest returns.
        for n,target,new in [('begin','mt76_dma_alloc_queue',self.begin),
                             ('provider','airoha_npu_wlan_alloc_queue_mem',self.provider)]:
            pc=h.sym[target][0];found=[]
            for (vm,handle),(args,kw) in h.obs.hooks.calls.items():
                start=kw.get('begin',args[3] if len(args)>3 else 1);end=kw.get('end',args[4] if len(args)>4 else 0)
                if vm is not u or handle not in u._callbacks or start!=pc or end!=pc:continue
                callback=args[1]
                if any(getattr(cell.cell_contents,'__self__',None) is w and getattr(cell.cell_contents,'__name__',None)==n
                       for cell in (callback.__closure__ or ())):found.append(handle)
            need(len(found)==1,'Missing unique boot queue observer: '+n+' '+str([
                (getattr(a[1],'__name__',''),[getattr(x.cell_contents,'__name__',type(x.cell_contents).__name__)
                  for x in (getattr(a[1],'__closure__',None) or ())],list(a[3:5]),kw) for (vm,_),(a,kw) in h.obs.hooks.calls.items()
                if vm is u and (kw.get('begin')==pc or pc in a[3:5])]))
            u.hook_del(found[0]);self.hook(target,new)
        for n in ('mt7996_npu_hw_init','__mt7996_npu_hw_init','mt76_npu_start_irqs','mt7996_dma_rro_start',
                  'mt76_alloc_radio_phy','mt7996_init_tx_queues','airoha_npu_wlan_validate_tx_buffers_session'):
            self.hook(n,lambda n=n:self.fns.append(n))
        self.hook('mt76_dma_rx_queue_init',lambda:self.napi.append(u.reg_read(l.A[1])))
        def bar(_,op,a,n,value,__):
            if self.stage=='hardware' and any(a==BAR+r['bar'] for r in w.rows):
                need(n==4,'Descriptor base width');self.desc_writes.append((a-BAR,value))
        u.hook_add(UC_HOOK_MEM_WRITE,bar,begin=BAR,end=BAR+0xfffff)

    def begin(self):
        u,w=self.u,self.w
        dev,q,hw,n,buf,base=[u.reg_read(x) for x in l.A[:6]]
        need(self.stage=='band1' and dev==MT and q==w.objects[-1] and len(w.objects)==5 and
             not w.active and n==512 and not buf and not rd(u,q+32,8) and not rd(u,q+16,8),'Unexpected TX1 queue')
        ret=u.reg_read(l.A[30])
        w.active=dict(name='tx1',q=q,idx=None,hw=hw,n=n,buf=buf,bar=base+16*hw,
                      count=rd(u,LIFE+2248),pool=0,entry=0,desc=0,dma=0,ret=ret)
        need(w.active['bar']==0xd4420,'Wrong secondary TX BAR: '+hex(w.active['bar']))
        if ret not in w.returns:
            w.returns.add(ret)
            def returned(*_):
                if w.active and w.active['ret']==ret:w.finish()
            u.hook_add(UC_HOOK_CODE,returned,begin=ret,end=ret)

    def provider(self):
        a,b,d,n,stride,entry,event=[self.u.reg_read(r) for r in l.A[:7]]
        r=self.w.active
        need(r and r['name']=='tx1' and (a,b,d,n,stride,entry,event)==(P,EP,DMA_DEV,r['n'],208,40,0),
             'Incorrect TX1 provider geometry')
        r.update(stride=stride,event=False)

    def external(self,name,v):
        u,h,w=self.u,self.h,self.w;a,b,d,e,f,_,_=v
        if name=='page_pool_alloc_frag' and self.stage=='rro-start':
            pp=w.pools[a];q=pp['r'];addr=rd(u,BAR+q['bar'])
            need(q['idx']==8 and d==q['buf'] and addr!=q['dma'] and not pp['used'] and
                 self.napi==[8],'Unexpected first RRO refill')
            native=addr|0x20000000
            self.frontier=dict(name=q['name'],q=q['idx'],requested=d,linux_dma=q['dma'],radio_desc=addr,
                 linux_va=q['desc'],linux_first=bytes(u.mem_read(q['desc'],32)).hex(),
                 native_first=bytes(self.rv.mem_read(native,32)).hex(),queued=rd(u,q['q']+52),
                 indices=[rd(u,BAR+q['bar']+4*k) for k in range(4)],pool_owned=True,
                 first_page_not_delivered=True,napi_registered=MT+0x960+q['idx']*496 in w.napis)
            u.emu_stop();return True
        if name=='__kmalloc_noprof' and self.stage in ('phy-entry','band1','band2'):
            need(a==self.f['mphy_bytes']+self.f['radio_bytes'] and b==3520 and h.lock==[MT+26992] and
                 h.where(u.reg_read(l.A[30])-4).startswith('mt76_alloc_radio_phy+'),'Wrong retained radio allocation')
            value=h.alloc(a);self.phys.append(value)
        elif name=='dma_alloc_attrs' and w.active and w.active['name']=='tx1':
            r=w.active
            need((a,b,f)==(DMA_DEV,r['n']*208,0) and r['entry'] and not r['desc'] and self.sp-0xf000<d<self.sp,
                 'Unowned TX1 descriptors')
            value,addr=w.mem.coherent(b,'tx1');put(u,d,addr,8);r.update(desc=value,dma=addr)
        elif self.stage=='hardware' and name=='enable_irq':
            need(a in (70,71) and a not in self.irqs and not rd(u,MT+self.f['irq']+28,1)==0,
                 'Unexpected IRQ enable: '+str(a))
            self.irqs.append(a);value=0
        elif self.stage=='hardware' and name=='regmap_update_bits_base':
            addr=0x1e900000+b;bit={0x30d034:1<<16,0x30d038:1<<17}.get(b)
            need(a==l.REGMAP and bit and d==e==bit and not any(v[4:]),'Unexpected IRQ arm: '+str(v))
            self.mem.put32(addr,self.mem.get32(addr)|bit);value=0
        else:return self.orig_external(name,v)
        u.reg_write(l.A[0],value);u.reg_write(l.PC,u.reg_read(l.A[30]));return True

    def rpc(self,serial,packet):
        a=g.words(packet);need(len(packet)==80 and self.stage=='hardware' and serial==self.wire.pos+1,
                             'Unexpected hardware RPC: '+str((serial,len(packet),self.stage)))
        row=dict(serial=serial,header=list(a[:7]),cmd=list(a[11:14]) if a[1]==1 else None)
        write(self.out/'pending.json',row)
        if self.fast:self.fast.command=tuple(a[11:14]) if a[1]==1 else None
        flags,reply=self.original_wire(serial,packet);b=g.words(reply)
        if serial>=335:
            names=('rro0','rro2','msdu0','msdu1','msdu2','rro-ind','txfree0','tx1','tx0')
            byname={r['name']:r for r in self.w.rows}
            rings={}
            for n in names:
                q=byname[n];rings[n]=dict(base=q['bar'],registers=[rd(self.u,BAR+q['bar']+i*4) for i in range(4)],
                    retained_dma=q['dma'],size=q['n'],queued=rd(self.u,q['q']+52))
            with (self.out/'host-rings.jsonl').open('a') as fd:
                fd.write(json.dumps(dict(serial=serial,flags=flags,rc=b[14],rings=rings))+'\n')
        if self.fast:
            self.fast.command=None;write(self.out/'callback-scopes.json',self.fast.stats)
        row.update(flags=flags,reply=list(b),rc=b[14] if a[1]==1 else None)
        self.rpcs.append(row);write(self.out/'commands.json',self.rpcs)
        print('Native hardware reply',serial,row['cmd'],row['rc'],flush=True)
        return flags,reply

    def call(self,stage,entry,args,stop=None):
        u=self.u;old=u.context_save();self.stage=stage;self.h.stage_name='hardware-start-test';first=self.wire.pos
        try:
            u.reg_write(l.SP,self.sp);u.reg_write(l.A[30],l.END)
            for reg,v in zip(l.A,args):u.reg_write(reg,v)
            end=stop or l.END
            u.emu_start(entry,end,count=30000000)
            if stage=='rro-start' and hasattr(self,'frontier'):
                self.calls.append(dict(stage=stage,rc=None,first=first,after=self.wire.pos,stopped_at='page_pool_alloc_frag'))
                return None
            need(u.reg_read(l.PC)==end and (stop or u.reg_read(l.SP)==self.sp) and not self.h.lock,'Unbalanced '+stage)
            rc=hc.s32(u.reg_read(l.A[0])) if not stop else None
            self.calls.append(dict(stage=stage,rc=rc,first=first,after=self.wire.pos))
            return rc
        except BaseException:
            where=self.h.where(u.reg_read(l.PC));lr=self.h.where(u.reg_read(l.A[30])-4)
            write(self.out/'stopped.json',dict(stage=stage,host=where,caller=lr,wire=self.wire.pos,
                  firmware_pc=hex(self.rv.reg_read(self.wire.peer.rvpc)),unmodeled=str(self.mem.unmodeled)))
            raise
        finally:
            u.context_restore(old);self.stage=None;self.h.stage_name=None

    def owner(self,i):
        u,f=self.u,self.f;m=rd(u,MT+f['phys']+8*i,8);r=rd(u,m+f['priv'],8)
        need(m==self.phys[i-1]==rd(u,MT+f['held_phys']+8*i,8) and rd(u,m+f['pdev'],8)==MT and
             rd(u,m+f['band'],1)==i and r==m+f['mphy_bytes'] and rd(u,r+f['radio_dev'],8)==MT and
             rd(u,r+f['radio_mphy'],8)==m,'Secondary PHY ownership differs')
        return m,[rd(u,m+f['qtx']+8*k,8) for k in range(f['psd']+1)]

    def run(self):
        w,h,u,f=self.w,self.h,self.u,self.f
        need(len(w.rows)==20 and len(w.objects)==4 and self.wire.pos==301 and
             not rd(u,MT+f['phys']+8,8) and not rd(u,MT+f['phys']+16,8),'Wrong primary ownership')
        if self.profile=='queues':
            self.call('phy-entry',h.sym['mt7996_register_phy'][0],(MT,1),h.sym['mt7996_eeprom_parse_hw_cap'][0])
            m,qs=self.owner(1);need(not any(qs) and len(w.rows)==20 and self.wire.pos==301,'Unexpected pre-EEPROM TX1')
            write(self.out/'phy-entry.json',dict(owned=True,tx_queue=False,no_radio_reply=True,calls=self.calls));return
        for i in (1,2):
            need(self.call('band'+str(i),self.entry,(MT,i))==0,'Queue-only radio unit failed')
            m,qs=self.owner(i);q=w.rows[-1]
            need(q['name']=='tx1' and q['rc']==0 and len(w.rows)==21 and qs==[q['q']]*(f['psd']+1) and
                 rd(u,MT+f['held_count'])==5 and rd(u,MT+f['held_queues']+32,8)==q['q'] and
                 rd(u,q['q']+f['qflags'],2)==(f['npu_flag']|(f['tx_type']<<f['type_shift'])|(1<<f['ring_shift'])),
                 'Band TX queues do not share the retained TX1 owner')
        q0,q1=w.rows[0],w.rows[-1]
        need(q0['q']!=q1['q'] and rd(u,MT+f['qtx'],8)==q0['q'] and self.wire.pos==301,'Primary TX alias or extra wire')
        write(self.out/'queues.json',dict(phys=self.phys,tx0=q0,tx1=q1,band2_aliases_tx1=True,
                    queues=len(w.rows),pages=w.mem.bitmap.bit_count(),wire=self.wire.pos,calls=self.calls))
        rc=self.call('hardware',h.sym['mt7996_npu_hw_init'][0],(MT,))
        irq=MT+f['irq']
        state=dict(rc=rc,wire=self.wire.pos,claimed=rd(u,MT+f['claimed'],1),prepared=rd(u,MT+f['prepared'],1),
                   token_start=rd(u,MT+f['token'],2),regs=self.desc_writes,funcs=self.fns,irqs=self.irqs,
                   requested=rd(u,irq+8,8),blocked=rd(u,irq+16,8),running=rd(u,irq+28,1),
                   provider_error=hc.s32(rd(u,P+1468)),journal=c.journal(h)[0],radio_commands=len(h.cmds))
        write(self.out/'hardware.json',state)
        if rc:return
        need(state['claimed']==state['prepared']==state['running']==1 and self.irqs==[70,71] and
             state['requested']==3 and not state['blocked'] and not state['provider_error'],'Startup ownership/IRQ discrepancy')
        before=self.wire.pos;need(self.call('duplicate',h.sym['mt7996_npu_hw_init'][0],(MT,))==-16 and
                                 before==self.wire.pos,'Duplicate TX lease after hardware init')
        rnames=('rro0','rro2','msdu0','msdu1','msdu2','rro-ind','tx1','tx0')
        gets=[v['reply'][13] for v in self.rpcs if v['cmd'] and v['cmd'][0]>>4==3 and v['cmd'][1]==4]
        rows={r['name']:r for r in w.rows};need(len(gets)==8 and self.desc_writes==[(rows[n]['bar'],a) for n,a in zip(rnames,gets)],
                                               'Missing returned ring base or register write')
        maps={n:dict(native_bus=a,radio_offset=rows[n]['bar'],retained_host_dma=rows[n]['dma'],size=rows[n]['n'],
                     radio_readback=rd(u,BAR+rows[n]['bar']),registers=[rd(u,BAR+rows[n]['bar']+4*k) for k in range(4)])
              for n,a in zip(rnames,gets)}
        write(self.out/'handoff.json',dict(bases=maps,tx=w.tx,bar=rd(u,MT+f['bar'],8),
              parked=g.j.words(self.rv,g.j.STATE+20,8),drain=g.j.words(self.rv,g.j.STATE+52,13)))
        if self.profile.startswith('packet'):return self.branches()
        return self.refill()

    def refill(self):
        w,h,before=self.w,self.h,self.wire.pos
        rc=self.call('rro-start',h.sym['mt7996_dma_rro_start'][0],(MT,))
        if rc is None:
            write(self.out/'rro-frontier.json',dict(first=self.frontier,calls=self.calls,hardware_rc=0,
                  physical=False,radio_commands=len(h.cmds)))
            return
        write(self.out/'rro-start.json',dict(rc=rc,qids=self.napi,wire=self.wire.pos,callbacks=w.napis,
             calls=self.calls,radio_commands=len(h.cmds),physical_drains=g.j.words(self.rv,g.j.STATE+52,13)))
        need(rc==0 and self.napi==[8,10,11,12,13,17] and self.wire.pos==before and not h.cmds,
             'RRO start did not enable the six expected NAPIs')

    def branches(self):
        root=self.out
        def fingerprint():
            d=sha256()
            for row in self.w.mem.allocs:
                n=row['size'];a=bytes(self.u.mem_read(row['cpu'],n))
                need(a==bytes(self.rv.mem_read(g.alias(row['dma']),n)),'DMA alias differs after startup')
                d.update(a)
            for r in self.w.rows:d.update(self.u.mem_read(r['q'],128))
            for ptr,n in ((MT,65536),(P,4096),(LIFE,4096)):d.update(self.u.mem_read(ptr,n))
            d.update(bytes.fromhex(c.journal(self.h)[0]))
            return d.hexdigest()
        need(len(list(Path('/proc/self/task').iterdir()))==1,'Not a single stopped hardware owner')
        live=fingerprint()
        def branch(out,fn,pin=None):
            out.mkdir();sys.stdout.flush();pid=os.fork()
            if not pid:
                self.out=out
                try:fn();sys.stdout.flush();os._exit(0)
                except BaseException:traceback.print_exc();sys.stderr.flush();os._exit(1)
            _,status=os.waitpid(pid,0);rc=os.waitstatus_to_exitcode(status)
            need(fingerprint()==live,'Diagnostic child changed programmed parent')
            write(out/'status.json',dict(status=rc,parent_unchanged=True,parent=live,source=pin))
            print('Programmed-owner probe',out.name,rc,flush=True);return rc
        rx=branch(root/'refill',self.refill)
        modes=list(getattr(self,'packet_modes',(None,)));lane=root/'packet_lane.py';rc=0
        limit=16 if len(modes)>1 else 8
        for i in range(1,limit+1):
            if i>1 and rc:
                marker=self.trial/f'packet-{i:02d}.json';until=time.monotonic()+getattr(self,'retry_seconds',210)
                while not marker.exists():
                    if (self.trial.parent/'finish').exists() or time.monotonic()>until:
                        raise ValueError('No passing packet probe; programmed owner retained')
                    time.sleep(.5)
                pin=json.loads(marker.read_bytes());lane=self.trial/f'packet-{i:02d}.py'
                need(sha256(lane.read_bytes()).hexdigest()==pin,'Changed retry source')
            def packet():
                self.packet_mode=modes[0]
                if self.packet_mode:write(self.out/'mode.json',dict(mode=self.packet_mode,attempt=i))
                for name in ('packet.elf','kernel.elf','packet-layout.json'):
                    (self.out/name).symlink_to(root/name)
                runpy.run_path(str(lane))['exercise'](self)
            rc=branch(root/f'packet-{i:02d}',packet,sha256(lane.read_bytes()).hexdigest())
            if not rc:
                need(not rx,'Unqualified native RX refill observation')
                modes.pop(0)
                if not modes:return
        raise ValueError('No successful packet lane')


def exercise(h,w,wire,out,trial):Start(h,w,wire,out,trial).run()

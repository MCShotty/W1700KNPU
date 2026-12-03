"""A separate NPU API caller on a fresh paired endpoint; never advance the radio MCU."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import tempfile

from paired import PairHost, ProviderTransport, EP, MT, P, LIFE, _dma, g, hc, l, need, put, rd, selected
from bus import COHERENT, DMA_DEV
from queues import World
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_WRITE
from unicorn import riscv_const as rvregs
from test_provider_plan_native import DISPATCH, END as RV_END
from test_firmware_memory_layout import STACK_TOPS

SIZES=(0x20000,0x20000,0x40000,0x40000,0x40000,0x40000)


def scoped_guards(cpu,kind,spans):
    """Reject all guest accesses except the specified inclusive/exclusive intervals."""
    edges=[]
    for a,z in sorted(spans):
        need(0<=a<z<=1<<32,'Invalid observation interval')
        if edges and a<=edges[-1][1]:edges[-1]=(edges[-1][0],max(z,edges[-1][1]))
        else:edges.append((a,z))
    def guard(*args):
        address,size=(args[1],args[2]) if kind==UC_HOOK_CODE else (args[2],args[3])
        need(any(a<=address and address+size<=z for a,z in edges),
             'RRO callback outside verified interval '+str((kind,hex(address),size)))
    handlers=[];prev=0
    for a,z in edges:
        if prev<a:handlers.append(cpu.hook_add(kind,guard,begin=prev,end=a-1))
        # RV32 accesses are at most eight bytes here. Check straddles at the boundary.
        handlers.append(cpu.hook_add(kind,guard,begin=max(a,z-7),end=z-1));prev=z
    if prev<1<<32:handlers.append(cpu.hook_add(kind,guard,begin=prev,end=0xffffffff))
    return handlers


def publish_dispatch(peer,manifest,element,table,stage,progress):
    path=_dma.PAIR/'logical/checked-pair/components/rro-wire.elf'
    g.j.checked(path,manifest['components']['rro-wire']['sha256'])
    with path.open('rb') as fd:
        sy=l.ELFFile(fd).get_section_by_name('.symtab')
        symbol=lambda n:sy.get_symbol_by_name(n)[0]['st_value']
        start=symbol('npu_rro_native_publish');broker=symbol('npu_emulation_rro_session_state')
        cache=symbol('last_extent')
        metadata=[(symbol(n),symbol(n)+sz) for n,sz in (
            ('npu_emulation_admission_state',44),('npu_emulation_barrier_state',104),
            ('npu_emulation_control_v2_state',20),('npu_emulation_bootstrap_state',20))]
    rom=[s for s in manifest['sections'] if s['component']=='rro-wire' and not s['flags']&1]
    execs=[(s['start'],s['end']) for s in rom if s['flags']&4]
    mem,cpu=peer.h,peer.h.cpu
    for s in rom:
        need(sha256(cpu.mem_read(s['start'],s['end']-s['start'])).hexdigest()==s['sha256'],'RRO code/data drift')
    stack=(STACK_TOPS[0]-0x4000,STACK_TOPS[0])
    effects=[(table,table+4),element]
    reads=[stack,(broker,broker+30588),(cache,cache+4),*effects,*metadata,*[(s['start'],s['end']) for s in rom]]
    writes=[stack,(broker+232,broker+30588),(cache,cache+4),*effects]
    def run(pc,stops):
        need(pc==DISPATCH and not stops and stage.stage_name=='publish','Unexpected RPC entry')
        mem.stops=set();mem.stop=None;mem.skip_once=None
        cpu.emu_start(pc,start,timeout=120000000,count=3000000)
        need(cpu.reg_read(peer.rvpc)==start,'Native publish not called')
        ra=cpu.reg_read(rvregs.UC_RISCV_REG_RA);sp=cpu.reg_read(rvregs.UC_RISCV_REG_SP)
        status=cpu.reg_read(rvregs.UC_RISCV_REG_MSTATUS)
        need(any(a<=ra<z for a,z in execs) and stack[0]<=sp<stack[1] and not status&8 and
             mem.get32(cache)==139,'Wrong native callback frame or first extent cache')
        # Old observers inspect every boot instruction and every stack access in Python.
        # The two cold phases keep them; only this original leaf/callee tree uses range guards.
        scoped=[]
        cpu.hook_del(mem.instruction_hook);cpu.hook_del(mem.callback_hook)
        for _,_,handle in mem.stage_memory_hooks:cpu.hook_del(handle)
        try:
            for kind,allowed in ((UC_HOOK_CODE,execs),(UC_HOOK_MEM_READ,reads),(UC_HOOK_MEM_WRITE,writes)):
                scoped.extend(scoped_guards(cpu,kind,allowed))
            last=0;pc=start
            for part in range(8):
                cpu.emu_start(pc,ra,timeout=45000000,count=16000000)
                pc=cpu.reg_read(peer.rvpc);seen=progress()
                if pc==ra:break
                need(seen>last,'No native publication progress at '+hex(pc))
                print('Publication observation',part+1,hex(pc),seen,flush=True);last=seen
            need(cpu.reg_read(peer.rvpc)==ra and cpu.reg_read(rvregs.UC_RISCV_REG_SP)==sp and
                 cpu.reg_read(rvregs.UC_RISCV_REG_MSTATUS)==status and mem.get32(cache)==2,
                 'Native publication did not return normally: '+str((hex(pc),progress(),mem.get32(cache))))
        finally:
            for handle in scoped:cpu.hook_del(handle)
            mem.instruction_hook=cpu.hook_add(UC_HOOK_CODE,mem.code_hook)
            mem.callback_hook=cpu.hook_add(UC_HOOK_CODE,mem.native_callback)
            mem.stage_memory_hooks=[(k,cb,cpu.hook_add(k,cb)) for k,cb,_ in mem.stage_memory_hooks]
        cpu.emu_start(ra,RV_END,timeout=120000000,count=3000000)
        need(cpu.reg_read(peer.rvpc)==RV_END,'RRO mailbox did not return');return RV_END
    return run


class NpuCaller(PairHost):
    stage_name=None
    def external(self,name,args):
        if name=='__kmalloc_large_noprof' and self.stage_name=='open':
            u=self.u;size=u.reg_read(l.A[0])
            need(34052<=size<=35000 and not rd(u,LIFE+2312,8) and self.lock==[MT+2200,P+1264],
                 'Wrong RRO journal allocation '+str(size))
            u.reg_write(l.A[0],self.alloc(size));u.reg_write(l.PC,u.reg_read(l.A[30]));return True
        return super().external(name,args)

    def reg(self,op,reg,value):
        if op!='regmap_write' or reg!=hc.SERIAL or self.regs[hc.LENGTH]!=256:
            return super().reg(op,reg,value)
        opcodes={'open':1,'allocate':2,'publish':3}
        need(self.stage_name in opcodes and self.order==[hc.ADDR,hc.LENGTH,hc.FLAGS] and
             self.regs[hc.ADDR]==hc.DMA and self.regs[hc.FLAGS]==1 and self.regs[reg]+1==value and
             self.lock==[MT+2200,P+1264,hc.CTRL], 'Out-of-context RRO mailbox: '+str((self.stage_name,self.order,self.lock)))
        raw=bytes(self.u.mem_read(hc.BUF,256));words=g.words(raw)
        need(words[1:4]==(2,0x3151524e,1) and words[6]==opcodes[self.stage_name],
             'Not the checked RRO operation')
        self.order.clear();flags,reply=self.peer.wire(value,raw);ans=g.words(reply)
        need(flags==7 and len(reply)==256 and ans[1:7]==(2,0x3152524e,1,words[4],words[5],words[6]),
             'RRO response did not correlate to the submitted operation')
        self.regs[hc.FLAGS]=flags;self.u.mem_write(hc.BUF,reply);self.regs[reg]=value
        self.wires.append(dict(doorbell=value,bytes=256,op=words[6],sequence=words[5]));return 0


class StageWorld(World):
    def external(self,name,v):
        h,u=self.host,self.u
        if name=='dma_alloc_attrs' and h.stage_name in ('prepare','allocate'):
            a,n,out,gfp,attr=v[:5]
            need(a==DMA_DEV and attr==0 and self.active is None and h.lock==[MT+2200,P+1264],
                 'Unowned stage allocation')
            if h.stage_name=='prepare':
                idx=len(self.tx)
                need(idx<6 and n==SIZES[idx] and out==LIFE+152+24*idx+8,'Wrong TX slot: '+str((idx,n,out-LIFE)))
                group=self.tx;role='stage-tx-'+str(idx)
            else:
                idx=len(self.rro);need(idx<3 and n==65536,'Wrong initial RRO allocation')
                group=self.rro;role='stage-rro-'+str(idx)
            va,dma=self.mem.coherent(n,role)
            put(u,out,dma,8);group.append((va,dma,n));u.reg_write(l.A[0],va);u.reg_write(l.PC,u.reg_read(l.A[30]))
            return True
        return super().external(name,v)


def run(out):
    code,data=_dma.published()
    mods,lock,src=selected(False,None)
    manifest=json.loads(g.j.checked(_dma.PAIR/'logical/checked-pair/manifest.json',_dma.MANIFEST))
    need(all(manifest[k]['sha256']==v for k,v in src['checked_npu_pair'].items()) and
         sha256(code).hexdigest()==manifest['code']['sha256'],'Wrong NPU pair')
    mail,=struct.unpack_from('<I',data,0x6328);need(mail==COHERENT,'Wrong coherent window')
    with tempfile.TemporaryDirectory() as tmp:
        elfs,hooks,_=_dma.make(Path(tmp),mods)
        install=g.j.Joint.install_memory_hook
        def record(mem,kind,callback):
            handle=install(mem,kind,callback)
            if not hasattr(mem,'stage_memory_hooks'):mem.stage_memory_hooks=[]
            mem.stage_memory_hooks.append((kind,callback,handle))
            return handle
        try:
            g.j.Joint.install_memory_hook=record
            peer=_dma.Peer(code,data,mail,True)
        finally:g.j.Joint.install_memory_hook=install
        need([k for k,_,_ in peer.h.stage_memory_hooks]==[UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE],
             'Unexpected cold memory observers')
        wire=_dma.Trace(peer,out/'wire.json')
        h=NpuCaller(elfs,hooks,data,'mt7996_mcu_init',peer=wire)
        w=h.queue_fixture=StageWorld(h,peer);w.tx=[];w.rro=[]
        w.mcu=ProviderTransport(w)
        w.prepare();h.execute();u=h.u
        need(h.reached and u.reg_read(l.PC)==h.sym['mt7996_mcu_init'][0] and not h.lock and len(h.cmds)==0,
             'Radio did not stop at MCU entry')
        boundary=_dma.verify(w,wire,h.stop,False);entry=u.reg_read(l.PC);original_sp=u.reg_read(l.SP)
        stack=bytes(u.mem_read(original_sp,hc.SPTOP-original_sp))
        need(wire.pos==23 and rd(u,LIFE+2256,8)==EP and rd(u,MT+16128)==1 and not rd(u,LIFE+2312,8)
             and rd(u,MT+27244,1)==1,'Incomplete V3 cold owner')
        frames=u.context_save();caller=h.alloc(65536)+0xf000;log=[]
        def invoke(stage,name,*args):
            need(not h.stage_name and not h.lock,'Re-entered independent API caller')
            h.stage_name=stage;before=wire.pos
            try:
                u.reg_write(l.SP,caller);u.reg_write(l.A[30],l.END)
                for reg,v in zip(l.A,args):u.reg_write(reg,v)
                u.emu_start(h.sym[name][0],l.END,count=12000000)
                rc=hc.s32(u.reg_read(l.A[0]))
                need(u.reg_read(l.PC)==l.END and u.reg_read(l.SP)==caller and not h.lock,'Incomplete '+name)
                log.append(dict(name=name,rc=rc,first=before,after=wire.pos));return rc
            except Exception:
                print(stage,h.where(u.reg_read(l.PC)),h.where(u.reg_read(l.A[30])-4),'wire',wire.pos,flush=True);raise
            finally:
                u.context_restore(frames);h.stage_name=None
        tx_array=MT+0xb2e8
        need(not any(u.mem_read(tx_array,48)) and invoke('prepare','mt7996_npu_prepare_tx_buffers',MT)==0,
             'Normal checked TX preparation failed')
        need(len(w.tx)==6 and [rd(u,tx_array+8*i,8) for i in range(6)]==[d for _,d,_ in w.tx] and
             invoke('duplicate','mt7996_npu_prepare_tx_buffers',MT)==-16 and log[-1]['first']==log[-1]['after'],
             'Duplicated or unpublished native TX lease')
        need(invoke('open','mt76_npu_rro_open',MT,0,tx_array,6)==0 and rd(u,LIFE+2312,8),
             'Independent normal V3 OPEN did not complete')
        outputs=h.alloc(128)
        for i,(role,index) in enumerate(((0,0),(0,1),(1,0))):
            a,b=outputs+i*16,outputs+i*16+8
            need(invoke('allocate','mt76_npu_rro_alloc',MT,role,index,65536,a,b)==0 and len(w.rro)==i+1
                 and (rd(u,a,8),rd(u,b,8))==w.rro[i][:2], 'Unpublished or wrong RRO extent')
        # Use just the selected driver's normal 64-KiB data initializer as an independent unit.
        # x24 points to the test caller's {cpu,dma} slot. No PCI branch or status is overridden.
        fill=h.sym['mt7996_register_device'][0]+0x7e8
        opcodes=(0xf81f8300,0xd2a00022,0x52800001,None,0xf85f8301,0x52bfe003,0x91404022,
                 0x91002021,0xb81fc023,0xeb02003f,0x54ffffa1)
        need(all(op is None or rd(u,fill+4*i)==op for i,op in enumerate(opcodes)) and
             rd(u,fill+12)>>26==0x25,'Changed RRO element initializer')
        va,dma,n=w.rro[2];need(n==65536 and rd(u,outputs+32,8)==va,'Wrong element owner')
        try:
            u.reg_write(l.SP,caller);u.reg_write(l.A[0],va);u.reg_write(l.A[24],outputs+40)
            u.emu_start(fill,fill+44,count=65536)
            expected=struct.pack('<II',0,0xff000000)*8192
            need(u.reg_read(l.PC)==fill+44 and bytes(u.mem_read(va,n))==expected==
                 bytes(peer.h.cpu.mem_read(g.alias(dma),n)),'Element signature differs in host/peer views')
        finally:u.context_restore(frames)
        # Model just the newly enrolled element as shared DMA. The CPU still performs every
        # load/store. Validate their order independently of the matching end-state bytes.
        rv=peer.h.cpu;alias=g.alias(dma);table=0x3e901fdc
        old_memory=peer.h.is_memory;old_run=peer.h.run;effects=Counter();cursor=0
        def admitted(a,size):
            return old_memory(a,size) or (h.stage_name=='publish' and alias<=a and a+size<=alias+n)
        def effect(cpu,op,a,size,value,_):
            nonlocal cursor
            write=op==UC_MEM_WRITE
            need(h.stage_name=='publish','RRO effect outside publication')
            if cursor in (0,1,49154):
                kind='table_store' if cursor==0 else 'table_read'
                expected_op=(table,4,cursor==0,alias)
            elif cursor<16386:
                kind='clear';expected_op=(alias+(cursor-2)*4,4,True,0)
            elif cursor<24578:
                kind='sign';expected_op=(alias+7+(cursor-16386)*8,1,True,255)
            elif cursor<32770:
                kind='check_sign';expected_op=(alias+7+(cursor-24578)*8,1,False,255)
            else:
                k=cursor-32770;kind='check_word'
                expected_op=(alias+4*k,4,False,0xff000000 if k&1 else 0)
            observed=value if write else int.from_bytes(cpu.mem_read(a,size),'little')
            need((a,size,write,observed)==expected_op,'Wrong native RRO effect at '+str((cursor,kind)))
            effects[kind]+=1;cursor+=1
        publish_run=publish_dispatch(peer,manifest,(alias,alias+n),table,h,lambda:cursor)
        watches=[rv.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,effect,begin=a,end=a+sz-1)
                 for a,sz in ((table,4),(alias,n))]
        try:
            peer.h.is_memory=admitted;peer.h.run=publish_run
            need(invoke('publish','mt76_npu_rro_publish',MT,0)==0,'First checked RRO element publication failed')
        finally:
            peer.h.is_memory=old_memory;peer.h.run=old_run
            for watch in watches:rv.hook_del(watch)
        need(cursor==49155 and peer.h.get32(table)==alias and bytes(u.mem_read(va,n))==expected==
             bytes(rv.mem_read(alias,n)), 'Incomplete table or element effects')
        for va,dma,n in w.tx+w.rro:
            w.mem.canary(va,dma,0);w.mem.canary(va,dma,n-4)
        owner=rd(u,LIFE+2312,8);local=bytes(u.mem_read(owner+216,30356))
        symbols=_dma.PAIR/'logical/checked-pair/components/rro-wire.elf'
        g.j.checked(symbols,manifest['components']['rro-wire']['sha256'])
        with symbols.open('rb') as f:
            broker,=l.ELFFile(f).get_section_by_name('.symtab').get_symbol_by_name('npu_emulation_rro_session_state')
            need(broker['st_size']==232+len(local),'Wrong firmware journal extent')
            remote=bytes(peer.h.cpu.mem_read(broker['st_value']+232,len(local)))
        fields=list(struct.unpack_from('<15I',local))
        need(local==remote and fields[2:5]==[1,3,1] and not any(fields[9:]),
             'Host and firmware journals or retirement domains differ: '+str(fields[:15]))
        need(u.reg_read(l.PC)==entry and u.reg_read(l.SP)==original_sp and
             stack==bytes(u.mem_read(original_sp,len(stack))) and not h.cmds and not h.packets and
             not rd(u,P+1468) and len(w.tx)==6 and len(w.rro)==3 and not any(g.j.words(peer.h.cpu,g.j.STATE+52,13)),
             'Independent call advanced the PCI frame or granted physical release')
        doc=dict(mode='native-reset',independent_npu_caller=True,lock=lock,manifest=_dma.MANIFEST,
                 provider_callbacks=len(w.mcu.provider_table),prefix=boundary,radio_commands=0,
                 radio_entry_unadvanced=True,hardware=False,physical_drain=False,calls=log,wire_count=wire.pos,
                 tx=w.tx,rro=w.rro,host_journal_header=fields,element_sha256=sha256(expected).hexdigest(),
                 element_effects=dict(effects),host_journal=sha256(local).hexdigest(),firmware_journal=sha256(remote).hexdigest(),
                 parked=g.j.words(peer.h.cpu,g.j.STATE+20,8))
        (out/'result.json').write_text(json.dumps(doc,indent=2)+'\n')
        print('Independent staging:',log,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('out',type=Path);run(p.parse_args().out)

"""Execute the linked mt76 queue -> real indirect MT7996 prepare -> real descriptor publisher."""
import hashlib
import json
from pathlib import Path
import sys

from elftools.elf.elffile import ELFFile
from unicorn import (Uc, UcError, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_PROT_EXEC,
                     UC_PROT_READ, UC_PROT_WRITE)
from unicorn import arm64_const as arm

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'2026-12-03-host-tx'))
from wire import A, put, rd, require

CORE, RADIO, END = 0x10000000,0x11000000,0x12000000
DEV, PHY, Q, BUS, DRIVER, DMA, SKB, BODY, CACHE, STACK, ENTRIES, RING = (
    0x40000000,0x40200000,0x40300000,0x40400000,0x40500000,0x40600000,
    0x40700000,0x40800000,0x40901000,0x40a00000,0x41000000,0x41200000)
TXWI = CACHE-76
BUFFER, TXMAP = 0x02880080, 0x02940000
OLD = {'mt76.ko':'afaabdcfc828feae163e17f20c3769257ae988fb0ced3f02778cb6567cff9022',
       'mt7996/mt7996e.ko':'1a2b21b0b92946a27fa0de0f0be19cee73fdd656c37db72bd2ee34ee4531b5af'}
QUEUE, ADMIT, PUB = 'mt76_dma_tx_queue_skb','mt76_npu_io_admit','mt76_npu_dma_add_buf'
PREP, WCID = 'mt7996_tx_prepare_skb','mt7996_get_tx_wcid'
TAKE, RELEASE, STATUS = 'mt76_token_consume','mt76_token_release','mt76_tx_status_skb_add'
FREE, TXWI_FREE, FINISH, PUT = 'mt7996_mac_tx_free','mt7996_txwi_free','__mt76_tx_complete_skb','mt76_put_txwi'
TASK, JIFFIES, OPS, CLEAN, EVENT, HW = 0x47000000,0x10f00000,0x47100000,0x47200000,0x47300000,0x47400000


class Module:
    def __init__(self, path, base, pin, names):
        self.base=base
        require(hashlib.sha256(path.read_bytes()).hexdigest()==pin,'Module SHA mismatch')
        with path.open('rb') as f:
            elf=ELFFile(f); syms=elf.get_section_by_name('.symtab')
            require(elf['e_machine']=='EM_AARCH64' and elf.little_endian,'Wrong radio ABI')
            text=elf.get_section_by_name('.text'); idx=elf.get_section_index('.text'); self.code=bytearray(text.data())
            self.funcs={s.name:(base+s['st_value'],s['st_size']) for s in syms.iter_symbols()
                        if s['st_shndx']==idx and (s.name in names or
                        ('generic-add' in names and s.name.startswith('mt76_dma_add_buf.')))}
            require(names-{'generic-add'} <= self.funcs.keys(), 'Requested functions not found')
            self.reloc={}
            for section in elf.iter_sections():
                if section['sh_type']!='SHT_RELA' or section['sh_info']!=idx:
                    continue
                for rel in section.iter_relocations():
                    pc=base+rel['r_offset']
                    if any(a<=pc<a+n for a,n in self.funcs.values()):
                        kind,name=rel['r_info_type'],syms.get_symbol(rel['r_info_sym']).name
                        if name=='jiffies' and kind in (275,286):
                            off=pc-base; word=int.from_bytes(self.code[off:off+4],'little')
                            require(rel['r_addend']==0,'Unexpected clock addend')
                            if kind==275:
                                pages=((JIFFIES>>12)-(pc>>12))&0x1fffff
                                require(word&0x9f000000==0x90000000,'Expected ADRP')
                                word=(word&~0x60ffffe0) | ((pages&3)<<29) | ((pages>>2)<<5)
                            else:
                                require(word&0xffc00000==0xf9400000,'Expected clock LDR')
                                word &= ~0x3ffc00
                            self.code[off:off+4]=word.to_bytes(4,'little')
                        else: self.reloc[pc]=(kind,name)
    def install(self, vm):
        vm.mem_map(self.base,(len(self.code)+4095)&~4095,UC_PROT_READ|UC_PROT_EXEC)
        vm.mem_write(self.base,bytes(self.code))


def modules(folder, pins):
    return [Module(folder/'mt76.ko',CORE,pins['mt76.ko'],{QUEUE,ADMIT,PUB,TAKE,RELEASE,STATUS,FINISH,PUT,'generic-add'}),
            Module(folder/'mt7996/mt7996e.ko',RADIO,pins['mt7996/mt7996e.ko'],{PREP,WCID,FREE,TXWI_FREE})]


def enqueue(images, *, npu, group, length, token, fixed, coherent=True, complete=None):
    vm=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    for image in images: image.install(vm)
    funcs=images[0].funcs | images[1].funcs
    entry={a:n for n,(a,_) in funcs.items()}
    relocs=images[0].reloc | images[1].reloc
    depth=(1024,512)[group]; head=depth-1
    for addr,sz in ((DEV,0x10000),(PHY,4096),(Q,4096),(BUS,4096),(DRIVER,4096),(DMA,4096),
                    (SKB,4096),(BODY,0x4000),(CACHE-4096,8192),(STACK,0x4000),(ENTRIES,0xa000),
                    (RING,depth*208),(END,4096),(TASK,4096),(JIFFIES,4096),(OPS,4096),(EVENT,4096),(HW,4096)):
        vm.mem_map(addr,sz,UC_PROT_READ|UC_PROT_WRITE)
    vm.mem_map(CLEAN,4096,UC_PROT_READ|UC_PROT_EXEC)
    vm.mem_write(CLEAN,bytes.fromhex('c0035fd6'))
    freelist=DEV+13360
    for addr,val,n in ((PHY,HW,8),(DEV,HW,8),(PHY+8,DEV,8),(PHY+36,group,1),(DEV+2240,BUS,8),(DEV+2248,DRIVER,8),
                       (DEV+64,Q,8),(DEV+80,Q,8),(DEV+96,Q,8),(DEV+2048,PHY,8),(DEV+16104,OPS,8),(OPS+48,CLEAN,8),
                       (DEV+0x4000+310,4096,2),(JIFFIES,100,8),
                       (DEV+2280,DMA,8),(DEV+26824,0x1 if npu else 0,8),(DEV+26832+28,1,1),
                       (DRIVER+8,76,2),(DRIVER+32,funcs[PREP][0],8),(DMA+696,(1<<37) if coherent else 0,8),
                       (freelist,CACHE,8),(freelist+8,CACHE,8),(CACHE,freelist,8),(CACHE+8,freelist,8),
                       (CACHE+16,TXMAP,8),(Q+16,ENTRIES,8),(Q+32,RING,8),(Q+42,head,2),
                       (Q+48,depth,4),(Q+52,2,4),(Q+64,0x200|group if npu else 0,2),
                       (SKB+40,0x4000,4),(SKB+112,length,4),(SKB+192,BODY,8),(SKB+200,BODY+128,8),
                       (SKB+188,0x3000,4)):
        put(vm,addr,val,n)
    vm.mem_write(BODY+128,bytes.fromhex('0200000000020200000000010800')+bytes(length-14))
    for reg,val in zip(A,(PHY,Q,0,SKB,0,0)):
        vm.reg_write(reg,val)
    vm.reg_write(arm.UC_ARM64_REG_SP,STACK+0x3f00)
    vm.reg_write(arm.UC_ARM64_REG_SP_EL0,TASK)
    vm.reg_write(A[30],END)
    visited=[]; calls=[]; maps=[]; synced=[]; history=[]
    ids={}; unmaps=[]; reports=[]; consumed=[]; cleanups=[]
    info=None; returned=None; before=None; after=None
    def getinfo(ptr):
        return (rd(vm,ptr+512,8),rd(vm,ptr+16,8),rd(vm,ptr+24,2),rd(vm,ptr+520))
    def step(u,pc,size,unused):
        nonlocal info,returned,before,after
        history.append(pc)
        if pc==CLEAN:
            require([u.reg_read(r) for r in A[:3]]==[DEV,Q,0],'Wrong queue cleanup callback')
            cleanups.append(Q);return
        require(any(a<=pc<a+n for a,n in funcs.values()),f'Unmodeled instruction {pc:#x} after {history[-4:]}')
        if pc in entry:
            visited.append(entry[pc])
            if entry[pc]==PREP:
                info=u.reg_read(A[5]); returned=u.reg_read(A[30]); before=getinfo(info)
        if pc==returned and info is not None and after is None: after=getinfo(info)
        if pc not in relocs: return
        kind,name=relocs[pc]
        require(kind in (282,283),f'Unmodeled executed relocation {name} type {kind} at {pc:#x}')
        if name in funcs:
            if kind==283: u.reg_write(A[30],pc+4)
            u.reg_write(arm.UC_ARM64_REG_PC,funcs[name][0]); return
        require(kind==283,'Unexpected external tail call: '+name)
        a=[u.reg_read(r) for r in A[:6]]
        calls.append(name); result=0
        if name=='memset':
            require(a[2]<=1024,'Unexpected clear'); u.mem_write(a[0],bytes([a[1]&255])*a[2]); result=a[0]
        elif name=='memcpy':
            require(a[2]==76 and a[1]==TXWI,'Unexpected metadata copy')
            u.mem_write(a[0],bytes(u.mem_read(a[1],a[2]))); result=a[0]
        elif name=='is_vmalloc_addr':
            require(a[0]==BODY+128,'Unexpected mapping storage')
        elif name=='dma_map_page_attrs':
            require(a[0]==DMA and a[2:6]==[128,length,1,0],'Wrong full-span DMA map')
            maps.append((BUFFER,a[3])); result=BUFFER
        elif name=='idr_alloc':
            require(a[:4]==[DEV+0x4118,CACHE,0,4096] and 0<=token<4096 and not ids and
                    rd(u,CACHE+24,8)==SKB,'Wrong token allocation')
            ids[token]=CACHE; result=token
        elif name=='idr_remove':
            require(a[:2]==[DEV+0x4118,token],'Wrong TXFREE identifier'); result=ids.pop(token,0)
        elif name=='__local_bh_enable_ip':
            require(a[1]==0x200 and rd(u,TASK+16)>=0x200,'Unbalanced bottom-half enable')
            put(u,TASK+16,rd(u,TASK+16)-0x200)
        elif name=='dma_unmap_page_attrs':
            require(a[:5]==[DMA,BUFFER,length,1,0],'Wrong TXP DMA unmap')
            unmaps.append((a[1],a[2]))
        elif name=='ieee80211_tx_status_ext':
            require(a[0]==HW and rd(u,a[1]+16,8)==SKB,'Wrong SKB completion')
            free=rd(u,a[1]+48,8)
            require(free and rd(u,free,8)==rd(u,free+8,8)==free,'Expected empty completion list')
            for where,v in ((SKB,free),(SKB+8,free),(free,SKB),(free+8,SKB)):put(u,where,v,8)
            reports.append(SKB)
        elif name=='napi_consume_skb':
            require(a[:2]==[SKB,1],'Wrong NAPI consumption');consumed.append(SKB)
        elif name in ('__dma_sync_single_for_cpu','__dma_sync_single_for_device'):
            require(a[:4]==[DMA,TXMAP,76,1],'Wrong TXWI sync'); synced.append(name)
        else: raise ValueError(f'Unmodeled dependency {name} at {pc:#x}')
        u.reg_write(A[0],result); u.reg_write(arm.UC_ARM64_REG_PC,pc+4)
    vm.hook_add(UC_HOOK_CODE,step)
    try: vm.emu_start(funcs[QUEUE][0],END,count=4000)
    except (UcError,ValueError) as exc: raise RuntimeError(f'{exc}; last PCs {[hex(n) for n in history[-8:]]}') from exc
    require(vm.reg_read(arm.UC_ARM64_REG_PC)==END and vm.reg_read(A[0])==head and rd(vm,Q+42,2)==0
            and rd(vm,Q+52)==3 and before==(SKB,BUFFER,length,2) and after==(0,BUFFER,0x8000|72,2)
            and maps==[(BUFFER,length)] and ids=={token:CACHE} and rd(vm,DEV+0x4000+306,2)==1 and
            calls.count('idr_alloc')==1 and visited.count(STATUS)==1,
            f'Unexpected callback or queue outcome: {before} -> {after}; {visited}')
    require(synced==([] if coherent else ['__dma_sync_single_for_cpu','__dma_sync_single_for_device']),
            'Streaming sync calls differ')
    require(rd(vm,TXWI+34,2)==token and rd(vm,TXWI+40)==BUFFER and rd(vm,TXWI+64,2)==length and
            rd(vm,TXWI+39,1)==1 and rd(vm,CACHE+24,8)==SKB,'MT7996 did not emit the FW-TXP mapping')
    if npu:
        require(visited==[QUEUE,ADMIT,PREP,TAKE,WCID,STATUS,PUB],'Wrong NPU call chain: '+str(visited))
        desc=bytes(vm.mem_read(RING+head*208,208))
        ctrl=int.from_bytes(desc[:4],'little'); span=(ctrl>>18)&8191
        require(ctrl&1 and span==(length if fixed else 72) and (ctrl>>1)&0x1ffff==76 and
                desc[4:8]==BUFFER.to_bytes(4,'little') and desc[16:92]==vm.mem_read(TXWI,76),
                f'NPU payload length {span}, expected {length if fixed else 72}')
    else:
        require(visited[:5]==[QUEUE,PREP,TAKE,WCID,STATUS] and len(visited)==6 and 'dma_add_buf' in visited[-1],
                'Wrong native WFDMA call chain: '+str(visited))
        desc=bytes(vm.mem_read(RING+head*16,16)); ctrl=int.from_bytes(desc[4:8],'little'); span=ctrl&0x3fff
        require(span==72 and int.from_bytes(desc[8:12],'little')==BUFFER,'Ordinary WFDMA parser changed')
    row=dict(group=group,length=length,token=token,form='fw-txp',coherent=coherent,npu=npu,
                     full_map_length=maps[0][1],txp_length=length,parser_length=after[2]&0x7fff,
                     published_length=span,call_chain=visited.copy(),dma_sync=synced)
    if complete:
        peer=complete(desc,row)
        require(npu and peer['wire_txp_length']==length and peer['staged_token']==token and not unmaps,
                'Submission is not a TX completion')
        # A normal one-MSDU v5 hardware completion, followed by a repeat of the same notification.
        for i,v in enumerate((1<<16,5<<16,peer['staged_token']|(0x7fff<<15))):put(vm,EVENT+i*4,v)
        chains=[]
        for duplicate in (False,True):
            mark=len(visited)
            for r,v in zip(A,(DEV,EVENT,12)):vm.reg_write(r,v)
            vm.reg_write(A[30],END)
            try:vm.emu_start(funcs[FREE][0],END,count=2200)
            except (ValueError,UcError) as exc:raise RuntimeError(f'{exc} on TXFREE; PCs {[hex(n) for n in history[-8:]]}') from exc
            chain=visited[mark:]; chains.append(chain)
            require(chain==([FREE,RELEASE] if duplicate else [FREE,RELEASE,TXWI_FREE,FINISH,PUT]) and
                    vm.reg_read(arm.UC_ARM64_REG_PC)==END and not ids and rd(vm,DEV+0x4000+306,2)==0 and
                    unmaps==[(BUFFER,length)] and reports==consumed==[SKB] and rd(vm,CACHE+24,8)==0 and
                    rd(vm,freelist,8)==rd(vm,freelist+8,8)==CACHE and rd(vm,TASK+16)==0 and
                    len(cleanups)==(4 if duplicate else 2),f'Incorrect completion/repeat: {chain}')
        row.update(peer=peer,txfree_chains=chains,unmapped_length=unmaps[0][1],skb_completions=len(reports))
    return desc,row


if __name__=='__main__':
    import argparse
    cli=argparse.ArgumentParser();cli.add_argument('folder',type=Path)
    args=cli.parse_args()
    for npu in (True,False):
        print(json.dumps(enqueue(modules(args.folder,OLD),npu=npu,group=0,length=1500,token=257,fixed=False)[1]))

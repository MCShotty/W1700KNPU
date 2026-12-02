"""Execute the pinned stock, official and rebased BA release constructors with modeled transport."""
import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn import arm64_const as arm

import link_radio as link
from link_radio import digest, get, path_under, read_pinned, require, save
sys.path.insert(0,str(link.ROOT/'tests/npu'))
import verify_rro_release_senders as historical

RADIO='d915d3a95f3c87eca623ca847ce74b6df4a546f8121f18f69eeb86ebecdecc16'
LINUX='mt7996_mcu_wed_rro_reset_sessions'
STOCK='uni_cmd_release_rro_setbl'
CALLBACK='stock-release-callback'
TEXT,FN,CB,STUB,EXIT=0x100000,0x100100,0x100400,0x101000,0x101f00
DATA,DEV,BUF,MSG,CMD,SID=0x200000,0x202000,0x203000,0x204000,0x205000,0x206000
STACK,SP=0x300000,0x303000
FP=STACK+0x800
RET=bytes.fromhex('c0035fd6')
API=('mt76_mcu_send_and_get_msg','os_alloc_mem','os_zero_mem','hif_mcu_alloc_msg','AndesInitCmdMsg',
     'AndesGetCmdMsgSeq','AndesAppendCmdMsg','chip_cmd_tx','os_free_mem','mtwf_dbg_prt',
     'UniCmdResultRsp','UniCmdResultToRsp')
SYMBOLS={name:STUB+i*16 for i,name in enumerate(API)}|{STOCK:FN,'DebugCategory':DATA,'DebugSubCategory':DATA+0x1000}
REG=[getattr(arm,'UC_ARM64_REG_X'+str(i)) for i in range(31)]


@dataclass
class Code:
    name:str
    data:bytes
    relocs:dict


def chunks(path, pins, stock):
    with path.open('rb') as f:
        elf=ELFFile(f)
        require(elf.elfclass==64 and elf.little_endian and elf['e_machine']=='EM_AARCH64' and
                elf['e_type']=='ET_REL','Expected AArch64 module')
        section=elf.get_section_by_name('.text');table=elf.get_section_by_name('.symtab')
        rt=elf.get_section_by_name('.rela.text')
        require(rt['sh_info']==elf.get_section_index('.text') and rt['sh_link']==elf.get_section_index('.symtab'),
                'Wrong text relocations')
        symbol,=table.get_symbol_by_name(STOCK if stock else LINUX)
        require(symbol['st_info']['type']=='STT_FUNC' and symbol['st_shndx']==elf.get_section_index('.text'),
                'Sender is not a text function')
        starts={symbol.name:(symbol['st_value'],symbol['st_size'])}
        if stock:starts[CALLBACK]=historical.STOCK_WINDOWS['release-callback'][:2]
        text=section.data(); result={}
        for n,(o,size) in starts.items():
            data=text[o:o+size]
            require(size==len(data) and 0<size<=512 and hashlib.sha256(data).hexdigest()==pins[n],'Sender bytes changed')
            result[n]=Code(n,data,{})
        for row in rt.iter_relocations():
            at=row['r_offset']
            for n,(lo,size) in starts.items():
                if lo<=at<lo+size:
                    offset=at-lo;sy=table.get_symbol(row['r_info_sym'])
                    require(offset%4==0 and offset not in result[n].relocs,'Unexpected overlapping relocation')
                    result[n].relocs[offset]=(row['r_info_type'],sy.name,row['r_addend'])
        return result


def relocated(chunk,base):
    buf=bytearray(chunk.data)
    for off,(kind,symbol,addend) in chunk.relocs.items():
        # Debug printing is deliberately disabled; entering that suffix is an error in this model.
        if chunk.name==STOCK and 0x11c<=off<0x15c:continue
        require(symbol in SYMBOLS,'Unknown constructor relocation: '+symbol)
        a=SYMBOLS[symbol]+addend;pc=base+off
        word,=struct.unpack_from('<I',buf,off)
        if kind==283:
            delta=a-pc
            require((word & 0xfc000000)==0x94000000 and delta%4==0 and -(1<<27)<=delta<1<<27,'Bad CALL26')
            word=(word&0xfc000000)|((delta>>2)&0x03ffffff)
        elif kind==275:
            pages=(a>>12)-(pc>>12)
            require((word&0x9f000000)==0x90000000 and -(1<<20)<=pages<1<<20,'Bad ADRP')
            word=(word&~((3<<29)|(0x7ffff<<5)))|((pages&3)<<29)|(((pages>>2)&0x7ffff)<<5)
        elif kind in (277,285):
            require((word&0xffc00000)==(0x91000000 if kind==277 else 0xb9400000),'Bad low relocation')
            low=a&0xfff
            if kind==285:require(low%4==0,'Unaligned data');low//=4
            word=(word&~(0xfff<<10))|(low<<10)
        else:raise ValueError('Unexpected constructor relocation '+str(kind))
        struct.pack_into('<I',buf,off,word)
    return bytes(buf)


class Machine:
    def __init__(self,code,stock):
        self.stock=stock
        self.u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
        u=self.u;u.mem_map(TEXT,0x2000);u.mem_map(DATA,0x8000,UC_PROT_READ|UC_PROT_WRITE)
        u.mem_map(STACK,0x4000,UC_PROT_READ|UC_PROT_WRITE)
        for n,chunk in code.items():
            base=CB if n==CALLBACK else FN
            u.mem_write(base,relocated(chunk,base))
        for n in API:u.mem_write(SYMBOLS[n],RET)
        u.mem_protect(TEXT,0x2000,UC_PROT_READ|UC_PROT_EXEC)
        u.hook_add(UC_HOOK_CODE,self.service,begin=STUB,end=STUB+16*len(API)-1)
        if stock:u.hook_add(UC_HOOK_CODE,self.unexpected_debug,begin=FN+0x11c,end=FN+0x15b)
        u.mem_write(CMD+8,struct.pack('<Q',SID))

    def unexpected_debug(self,*_):
        raise ValueError('Unexpected stock debug path')

    def service(self,u,pc,size,_):
        require((pc-STUB)%16==0,'Unexpected service entry');n=API[(pc-STUB)//16]
        x=[u.reg_read(i) for i in REG[:6]]
        self.events.append(n)
        if n=='mt76_mcu_send_and_get_msg':
            require(not self.stock and x[0]==DEV and x[1]==0x120057 and x[3:]==[14,1,0] and SP-32<=x[2]<=SP-14,
                    'Wrong Linux command or wait profile')
            self.packet=bytes(u.mem_read(x[2],x[3]));self.sent+=1
            u.reg_write(REG[0],self.status&0xffffffff)
        elif n=='os_alloc_mem':
            require(x[0]==DEV and SP-0x90<=x[1]<=SP-8 and x[2]==12,'Wrong stock allocation')
            u.mem_write(x[1],struct.pack('<Q',0 if self.fault=='payload' else BUF))
            u.reg_write(REG[0],1 if self.fault=='payload' else 0)
        elif n=='os_zero_mem':
            require(x[:2]==[BUF,12],'Wrong stock zero range')
            u.mem_write(BUF,bytes(12))
        elif n=='hif_mcu_alloc_msg':
            require(x[:3]==[DEV,12,0],'Wrong stock message size')
            u.reg_write(REG[0],0 if self.fault=='message' else MSG)
        elif n=='AndesInitCmdMsg':
            require(x[0]==MSG and SP-0x90<=x[1]<=SP-40,'Wrong stock attributes')
            attr=bytes(u.mem_read(x[1],40))
            require(attr[2]==0x57 and attr[4]==0x6f and struct.unpack_from('<H',attr,6)[0]==8 and
                    struct.unpack_from('<QQ',attr,24)==(SYMBOLS['UniCmdResultRsp'],SYMBOLS['UniCmdResultToRsp']),
                    'Wrong stock command attributes')
        elif n=='AndesGetCmdMsgSeq':
            require(x[0]==DEV,'Wrong sequence device');u.reg_write(REG[0],0x2a)
        elif n=='AndesAppendCmdMsg':
            require(x[:3]==[MSG,BUF,12],'Wrong appended buffer')
            self.packet=bytes(u.mem_read(BUF,12))
        elif n=='chip_cmd_tx':
            require(x[:2]==[DEV,MSG] and bytes(u.mem_read(MSG+0x2a,1))==b'\x2a' and self.packet is not None,
                    'Wrong transmit call')
            self.sent+=1;u.reg_write(REG[0],self.status&0xffffffff)
        elif n=='os_free_mem':
            require(x[0]==BUF,'Wrong stock free');self.frees+=1
        else:raise ValueError('Unexpected runtime service: '+n)

    def call(self,sid,status,callback=False,fault=None):
        u=self.u;self.packet=None;self.sent=self.frees=0;self.events=[]
        self.fault,self.status=fault,status
        u.mem_write(SP-0x100,b'\xa5'*0x110);u.mem_write(BUF-8,b'\xa5'*32)
        u.mem_write(SID,struct.pack('<H',sid));u.mem_write(MSG+0x2a,b'\xff')
        u.reg_write(arm.UC_ARM64_REG_SP,SP);u.reg_write(REG[29],FP);u.reg_write(REG[30],EXIT)
        u.reg_write(REG[0],DEV);u.reg_write(REG[1],CMD if callback else sid)
        u.emu_start(CB if callback else FN,EXIT,timeout=100_000,count=180)
        require(u.reg_read(arm.UC_ARM64_REG_PC)==EXIT and u.reg_read(arm.UC_ARM64_REG_SP)==SP and
                u.reg_read(REG[29])==FP and bytes(u.mem_read(SP-0x100,16))==b'\xa5'*16 and
                bytes(u.mem_read(SP,16))==b'\xa5'*16,'Constructor did not return within its stack frame')
        ret=u.reg_read(REG[0])&0xffffffff
        require(ret==(0 if callback else 1 if fault else status&0xffffffff),'Wrong sender/callback return')
        require(self.sent==int(not fault) and self.frees==int(self.stock and fault!='payload') and
                bytes(u.mem_read(BUF-8,8))==b'\xa5'*8 and bytes(u.mem_read(BUF+12,8))==b'\xa5'*8,
                'Transport/cleanup count or allocation boundary differs')
        if fault:require(self.packet is None,'Allocation failure submitted a message')
        else:
            expected=struct.pack('<4xHHH',6,8 if self.stock else 10,sid)+bytes(2 if self.stock else 4)
            require(self.packet==expected,'Encoded BA release body differs')
        return self.packet or b'',ret


def exercise(machine,callback):
    chain=hashlib.sha256();samples={};count=0
    for status in (0,-5,-110):
        for sid in range(1025):
            body,ret=machine.call(sid,status,callback=callback)
            chain.update(struct.pack('<Hii',sid,status,len(body))+body+struct.pack('<I',ret));count+=1
            if sid in (0,1024) and status==0:samples[str(sid)]=body.hex()
    failures=0
    if machine.stock:
        for sid in (0,1024):
            for f in ('payload','message'):machine.call(sid,-5,callback=callback,fault=f);failures+=1
    return dict(cases=count,allocation_faults=failures,rolling_sha256=chain.hexdigest(),body_samples=samples,
                body_bytes=12 if machine.stock else 14,tlv_bytes=8 if machine.stock else 10,
                modeled_transport_errors_propagated=not callback)


def run():
    e,_=read_pinned(link.HERE/'EVIDENCE.json',link.AUDIT)
    stage=get(link.link.SCRATCH,link.STAGE);rdir=get(link.link.SCRATCH,'ff3d-radio-b')
    radio,_=read_pinned(rdir/'wireless-result.json',RADIO)
    require(digest(link.ROOT/'firmware/source-lock.json')==radio['source_lock_sha256']==e['source']['hashes']['firmware/source-lock.json'],
            'Foreign radio receipt')
    cur=path_under(rdir,'work/mt76/mt7996/mt7996e.ko')
    off=path_under(stage,'official-snapshot/selected-components/root/lib/modules/6.18.64/mt7996e.ko')
    stock=path_under(link.ROOT,historical.STOCK)
    pins={'current':radio['raw']['linked']['mt7996e']['sha256'],'official':e['official_published_fit']['modules']['mt7996e']['sha256'],
          'stock':historical.STOCK_SHA}
    results={}
    for name,path in (('current',cur),('official',off),('stock',stock)):
        require(digest(path)==pins[name],'Module digest mismatch: '+name)
        is_stock=name=='stock'
        windows=({STOCK:historical.STOCK_BODIES[STOCK],CALLBACK:historical.STOCK_WINDOWS['release-callback'][2]} if is_stock else
                 {LINUX:historical.MT76_BODIES[LINUX] if name=='current' else
                        'fd6e693acb3c3611402aab685696e8fe75b2199b99ab0c5b942a081a5b9b145f'})
        machine=Machine(chunks(path,windows,is_stock),is_stock)
        results[name]=exercise(machine,False)
        if is_stock:results['stock_queued_callback']=exercise(machine,True)
        require(digest(path)==pins[name],'Module changed during replay')
    require(results['current']==results['official'],'Official and rebased senders disagree')
    return dict(format='w1700k-binary-release-constructors-v1',source_lock_sha256=radio['source_lock_sha256'],
                radio_receipt_sha256=RADIO,modules=pins,senders=results,session_ids=[0,1024],
                transport_results=[0,-5,-110],os_and_transport_modeled=True,wm_receiver_executed=False,
                physical_retirement=False,driver_loaded=False,hardware=False)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('name');a=p.parse_args()
    out=link.link.output_name(link.link.SCRATCH,a.name);out.mkdir()
    result=run();save(out/'result.json',result)
    print('Replayed released-module command constructors:',digest(out/'result.json'),flush=True)

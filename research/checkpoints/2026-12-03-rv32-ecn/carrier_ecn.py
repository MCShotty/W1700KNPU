"""Execute normal HWNAT controls and IP marking in the published v03/v08 RV32 firmware, entirely offline."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct

from capstone import Cs, CS_ARCH_RISCV, CS_MODE_RISCV32, CS_MODE_RISCVC
from unicorn import Uc, UC_ARCH_RISCV, UC_MODE_RISCV32, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn import riscv_const as reg

CODE, SRAM, MSG, STACK, STOP = 0x84000000,0x3e900000,0x40000000,0x41000000,0x42000000
FRAME=MSG+0x400
REGISTER=[getattr(reg,'UC_RISCV_REG_X'+str(i)) for i in range(32)]
SPECS={
    'v03':('e743d1b59a9ca6d043e38ff71075e8d28702a104b94abb17a4035514efda4643',
           '61a75afb052feed2ceb2f3023e16f50317c05c78f9c8e564bf01924ce39c7ec1',122336,3084,0x60a8,0x5df6,0x48f4),
    'v08':('7068a987bb95e89129a69de10d598f234a4400023eb23aacc8eb377e5f0fe0ea',
           '6fd9506e399ebb309801ac2ecc74d3e10fa66731afc828c76fde8a67b2153f49',125832,3092,0x6162,0x5eb2,0x4980)}
ENABLE,DEBUG,QID,THRESHOLD=SRAM+0x46e0,SRAM+0x46dc,SRAM+0xbc8,SRAM+0xbcc
MARK=CODE+0x6b90
u32=lambda b:struct.unpack('<I',b)[0]
word=lambda x:struct.pack('<I',x)
sha=lambda b:hashlib.sha256(b).hexdigest()


def need(ok,msg):
    if not ok:raise ValueError(msg)


class Image:
    def __init__(self,folder,kind):
        pin,dp,sz,ds,entry,handler,logger=SPECS[kind]
        files=[folder/('en7581_MT7996_npu_'+n+'.bin') for n in ('rv32','data')]
        need(all(f.is_file() and not f.is_symlink() and f.stat().st_size==expected for f,expected in zip(files,(sz,ds),strict=True)),
             'Not the two bounded public firmware files')
        self.code,self.data=[f.read_bytes() for f in files]
        need((len(self.code),len(self.data),sha(self.code),sha(self.data))==(sz,ds,pin,dp),'Wrong published firmware pair')
        self.entry,self.handler,self.logger=[CODE+x for x in (entry,handler,logger)]
        self.uc=Uc(UC_ARCH_RISCV,UC_MODE_RISCV32)
        for base,size,perm in [(CODE,(sz+4095)&~4095,UC_PROT_READ|UC_PROT_EXEC),(SRAM,0x10000,UC_PROT_READ|UC_PROT_WRITE),
                               (MSG,4096,UC_PROT_READ|UC_PROT_WRITE),(STACK,4096,UC_PROT_READ|UC_PROT_WRITE),
                               (STOP,4096,UC_PROT_READ|UC_PROT_EXEC)]:
            self.uc.mem_map(base,size,perm)
        self.uc.mem_write(CODE,self.code);self.uc.mem_write(SRAM,self.data)
        self.uc.emu_start(CODE+0x18,CODE+0x20,count=2)
        self.gp=self.uc.reg_read(REGISTER[3])
        need(self.rd(SRAM+0x140)==self.handler,'Actual DATA HWNAT function table disagrees')
        self.uc.hook_add(UC_HOOK_CODE,self.on_code)
        self.uc.hook_add(UC_HOOK_MEM_WRITE,self.on_write)
        self.uc.hook_add(UC_HOOK_MEM_READ,self.on_table,begin=SRAM+0x140,end=SRAM+0x143)

    def rd(self,a):return u32(self.uc.mem_read(a,4))
    def put(self,a,x):self.uc.mem_write(a,word(x))
    def read(self,a,n):return bytes(self.uc.mem_read(a,n))

    def on_table(self,uc,kind,addr,size,value,user):
        self.table_reads.append((addr,size))

    def on_write(self,uc,kind,addr,size,value,user):
        self.writes.append((addr,size,value))

    def string(self,addr):
        need(CODE<=addr<CODE+len(self.code),'Not a firmware string')
        end=self.code.index(0,addr-CODE, min(addr-CODE+200,len(self.code)))
        return self.code[addr-CODE:end].decode('ascii').strip()

    def on_code(self,uc,addr,size,user):
        self.executed.add(addr)
        if addr in self.stops:
            self.end=addr;uc.emu_stop()
        elif addr==self.logger:
            fmt=self.string(uc.reg_read(REGISTER[10]))
            arg=uc.reg_read(REGISTER[11])
            self.logs.append((fmt,self.string(arg) if '%s' in fmt and CODE<=arg<CODE+len(self.code) else arg))
            # Model only the format logger's return; never execute firmware I/O.
            uc.reg_write(REGISTER[10],0);uc.reg_write(reg.UC_RISCV_REG_PC,uc.reg_read(REGISTER[1]))

    def call(self,at,args=None,stops=()):
        self.executed=set();self.writes=[];self.logs=[];self.table_reads=[];self.stops=set(stops);self.end=None
        for r in REGISTER[1:]:self.uc.reg_write(r,0)
        for n,v in ({1:STOP,2:STACK+0x800,3:self.gp}|(args or {})).items():self.uc.reg_write(REGISTER[n],v)
        self.uc.emu_start(at,STOP,count=600)
        pc=self.uc.reg_read(reg.UC_RISCV_REG_PC)
        need(pc==STOP or pc in self.stops and pc==self.end,'Guest did not finish within the instruction budget')
        return self.uc.reg_read(REGISTER[10])

    def control(self,op,value):
        request=struct.pack('<4I',1,5,op,value)
        self.uc.mem_write(MSG,request)
        res=self.call(self.entry,{10:MSG})
        need(self.read(MSG,len(request))==request and self.handler in self.executed and
             self.table_reads==[(SRAM+0x140,4)] and len(self.logs)==1,'Did not execute the actual dispatcher and table handler')
        return res,self.logs[0]


def controls(img,kind):
    samples=0;chain=hashlib.sha256()
    for start in [(0,0,7),(1,1,5),(1,0,7)]:
        for op,values in [(0,[0]),(1,[0]),(2,[0,1]),(3,[0,3,7])]:
            for val in values:
                img.uc.mem_write(SRAM,img.data+bytes(65536-len(img.data)))
                if kind=='v08':
                    for addr,v in zip((ENABLE,DEBUG,QID),start,strict=True):img.put(addr,v)
                before=img.read(SRAM,65536);expected=bytearray(before)
                res,(msg,arg)=img.control(op,val)
                need(res==1,'Ordinary HWNAT control callback did not report handled')
                if kind=='v03':
                    need(msg=='L4S not support!!!','Official callback is different from the unsupported stub')
                    writes=[]
                else:
                    writes={0:[(ENABLE,0),(DEBUG,0)],1:[(ENABLE,1)],2:[(ENABLE,1),(DEBUG,val)],3:[(QID,val)]}[op]
                    label={0:'L4S_SET_DISABLE!!!',1:'L4S_SET_ENABLE!!!',2:'L4S_SET_DEBUG_%s!!!',3:'L4S_SET_QID: %u'}[op]
                    need(msg==label and (op!=2 or arg==('ENABLE' if val else 'DISABLE')) and (op!=3 or arg==val),
                         'Unexpected firmware diagnostic')
                    for adr,v in writes:struct.pack_into('<I',expected,adr-SRAM,v)
                global_writes=[(adr,size,value) for adr,size,value in img.writes if not STACK<=adr<STACK+4096]
                need(global_writes==[(adr,4,v) for adr,v in writes] and expected==img.read(SRAM,65536),
                     'Control changed different state than expected')
                chain.update(struct.pack('<5I',*start,op,val)+bytes(expected));samples+=1
    return dict(cases=samples,full_sram_readbacks=samples,rolling_sha256=chain.hexdigest(),handled_return=1)


def checksum(data):
    data+=bytes(len(data)%2);s=sum(struct.unpack('!%dH'%(len(data)//2),data))
    while s>>16:s=(s&65535)+(s>>16)
    return (~s)&65535


def frame(ip,dscp,ecn,tags,ppp):
    ds=(dscp<<2)|ecn
    payload=b'W1700K'
    udp=struct.pack('!4H',10000,10001,8+len(payload),0)+payload
    if ip==4:
        src,dst=bytes.fromhex('c0000201'),bytes.fromhex('c6336402')
        pseudo=src+dst+struct.pack('!BBH',0,17,len(udp))
        hdr=bytearray(struct.pack('!BBHHHBBH4s4s',0x45,ds,20+len(udp),1,0,64,17,0,src,dst))
        struct.pack_into('!H',hdr,10,checksum(bytes(hdr)))
    else:
        src,dst=bytes.fromhex('20010db8000000000000000000000001'),bytes.fromhex('20010db8000000000000000000000002')
        pseudo=src+dst+struct.pack('!I3xB',len(udp),17)
        hdr=struct.pack('!IHBB16s16s',(6<<28)|(ds<<20)|0x54321,len(udp),17,64,src,dst)
    udp=udp[:6]+struct.pack('!H',checksum(pseudo+udp) or 65535)+udp[8:]
    packet=bytes(hdr)+udp
    outer=bytes.fromhex('020000000002020000000001')+b''.join(struct.pack('!HH',tag,17) for tag in tags)
    if ppp:outer+=struct.pack('!HBBHHH',0x8864,0x11,0,1,len(packet)+2,0x21 if ip==4 else 0x57)
    else:outer+=struct.pack('!H',0x0800 if ip==4 else 0x86dd)
    return (outer+packet).ljust(60,b'\0'),len(outer)


def execute_frame(img,raw,at,args,changed,expected,stops=()):
    guard=b'\xa5'*16;addr=FRAME-16
    img.uc.mem_write(addr,guard+raw+guard)
    img.call(at,args,stops)
    actual=img.read(addr,len(raw)+32)
    need(actual==guard+expected+guard,'Packet or canary mismatch')
    writes=[(a,s,v) for a,s,v in img.writes if FRAME-16<=a<FRAME+len(raw)+16]
    need(writes==([] if changed is None else [(FRAME+changed,1,expected[changed])]),'Unexpected packet write')
    return actual[16:-16]


def marking(img):
    path=Counter();checks=Counter();chain=hashlib.sha256()
    for ip in (4,6):
        for tags in ((),(0x8100,),(0x88a8,0x8100)):
            for ppp in (False,True):
                for dscp in range(64):
                    for ecn in range(4):
                        raw,off=frame(ip,dscp,ecn,tags,ppp);expected=bytearray(raw)
                        n=off+1;expected[n]|=3 if ip==4 else 0x30
                        out=execute_frame(img,raw,MARK,{10:FRAME},n,expected)
                        need(len(img.writes)==1 and not img.logs,'Unexpected side effect of leaf')
                        path[f'ipv{ip}']+=1
                        if ecn==0:checks['not_ect_changed_to_ce']+=1
                        if ip==4:
                            need(checksum(raw[off:off+20])==0,'Invalid input IPv4 header')
                            valid=checksum(out[off:off+20])==0
                            need(valid==(ecn==3),'Unexpected checksum compensation')
                            checks['ipv4_valid_at_leaf_return' if valid else 'ipv4_not_valid_at_leaf_return']+=1
                        chain.update(out)
    # Do not send even the non-IP controls: only local Unicorn memory is involved.
    for payload in (bytes.fromhex('08060001080006040001')+bytes(20),bytes.fromhex('8864110000010006c02101010004')):
        raw=(bytes(12)+payload).ljust(60,b'\0')
        execute_frame(img,raw,MARK,{10:FRAME},None,raw);need(not img.writes,'Non-IP packet changed')
    return dict(packets=dict(path),observations=dict(checks),non_ip_unchanged=2,rolling_sha256=chain.hexdigest())


def queue_branch(img):
    # Exercise the genuine post-MMIO threshold comparison and call/return, not the device ring.
    ins=list(Cs(CS_ARCH_RISCV,CS_MODE_RISCV32|CS_MODE_RISCVC).disasm(img.code[0x6eae:0x6eb0],CODE+0x6eae))
    need(len(ins)==1 and ins[0].mnemonic=='c.jal' and ins[0].address+int(ins[0].op_str,0)==MARK,'Unexpected RV32C consumer call')
    img.uc.mem_write(SRAM,img.data+bytes(65536-len(img.data)))
    need(img.gp==SRAM+0x13a8 and img.rd(QID)==7 and img.rd(THRESHOLD)==100,'Changed initialized queue or threshold')
    raw,off=frame(4,46,1,(0x8100,),False);seen={}
    for depth in (0,99,100,101,127,255):
        expected=bytearray(raw);mark=depth>100
        if mark:expected[off+1]|=3
        execute_frame(img,raw,CODE+0x6d92,{14:depth,21:FRAME-32},off+1 if mark else None,expected,
                      (CODE+0x6d9c,CODE+0x6eb0))
        need((MARK in img.executed)==mark and img.end==(CODE+(0x6eb0 if mark else 0x6d9c)),'Wrong threshold path')
        seen[str(depth)]=mark
    return dict(initial_queue=7,initial_threshold=100,marked_by_depth=seen,modeled_queue_depth=True,ring_executed=False)


def run(official,carrier):
    stock,alt=Image(official,'v03'),Image(carrier,'v08')
    return dict(format='w1700k-rv32-carrier-ecn-v1',pairs={k:dict(code_sha256=v[0],data_sha256=v[1]) for k,v in SPECS.items()},
                controls={k:controls(i,k) for i,k in ((stock,'v03'),(alt,'v08'))},queue=queue_branch(alt),leaf=marking(alt),
                evidence='Executed vendor RV32 dispatcher, control, marking leaf and post-MMIO queue comparison',
                logging_modeled=True,physical_queue=False,checksum_offload_observed=False,live_network=False,hardware=False)


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    for label in ('official','carrier'):cli.add_argument(label,type=Path)
    a=cli.parse_args();print(json.dumps(run(a.official,a.carrier),indent=2))

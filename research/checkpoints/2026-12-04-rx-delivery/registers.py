"""Inventory literal host-adapter page roots; follow bounded intraprocedural constant addresses."""
from collections import deque
from pathlib import Path
import re
import runpy
import struct
from capstone import Cs, CS_ARCH_RISCV, CS_MODE_RISCV32, CS_MODE_RISCVC
from capstone.riscv import RISCV_OP_REG, RISCV_OP_MEM
from candidate import CK, SITE, END, ENTRY, BODY, digest, need, sha, get, i

BASE=0x84000000;PAGE=0x1ec0d000;MASK=0xffffffff
GHD=CK/'2026-09-05-npu-reset/ghidra-current-rv32-concurrent-final/en7581_MT7996_npu_rv32.bin.txt'
ORIG=runpy.run_path(str(CK/'2026-12-04-pcie-tail-credits/activation_edges.py'))['ORIG']
REGS=('zero','ra','sp','gp','tp','t0','t1','t2','s0','s1','a0','a1','a2','a3','a4','a5','a6','a7',
      's2','s3','s4','s5','s6','s7','s8','s9','s10','s11','t3','t4','t5','t6')
SAVED={'zero','sp','gp','tp','s0','s1',*REGS[18:28]}
LOAD={'lw','lhu','lh','lbu','lb'};STORE={'sw','sh','sb'}
BR={'beqz','bnez','beq','bne','bge','blt','bgeu','bltu','bltz','bgez','bgtz','blez'}
RANGES=[(BASE+0xf638,BASE+0xf832),(BASE+0xf832,SITE),(SITE,END),
        (BASE+0x47282,BASE+0x472b0),(ENTRY,ENTRY+308)]


def roots(blob):
    return [BASE+i for i in range(0,len(blob)-3,2) if struct.unpack_from('<I',blob,i)[0]&0xfffff07f==0x1ec0d037]


def walk(blob,root,lane=None):
    lo,hi=next((a,b) for a,b in RANGES if a<=root<b)
    dec=Cs(CS_ARCH_RISCV,CS_MODE_RISCV32|CS_MODE_RISCVC);dec.detail=True
    start={'zero':0}
    if lane is not None:start['a2']=lane
    initial={root:start};queue=deque([root]);hits=set();unknown=set();calls=set();exits=set();count=0
    while queue:
        pc=queue.popleft();r=initial[pc].copy();count+=1;need(count<12000,'Constant walk budget exhausted')
        ins=next(dec.disasm(blob[pc-BASE:pc-BASE+4],pc,count=1),None);need(ins is not None,'Undecodable root path')
        m=ins.mnemonic.removeprefix('c.');op=ins.operands
        def reg(k):return ins.reg_name(op[k].reg)
        def val(k):return r.get(reg(k)) if op[k].type==RISCV_OP_REG else op[k].imm
        def update(k,v):
            key=reg(k)
            if key=='zero':return
            if v is None:r.pop(key,None)
            else:r[key]=v&MASK
        def transfer(dst):
            if dst<lo or dst>=hi:exits.add((pc,dst));return
            if dst in initial:
                merged={k:v for k,v in initial[dst].items() if r.get(k)==v}
                if initial[dst]==merged:return
                initial[dst]=merged
            else:initial[dst]=r.copy()
            queue.append(dst)
        if m in BR:
            transfer(pc+op[-1].imm);transfer(pc+ins.size);continue
        if m in ('j','jr','ret'):
            if m=='j':transfer(pc+op[-1].imm)
            else:exits.add((pc,-1))
            continue
        if m in ('jal','jalr'):
            if m=='jal':target=pc+op[-1].imm
            elif len(op)==3 and val(1) is not None:target=(val(1)+val(2))&~1&MASK
            else:target=-1
            calls.add((pc,target));r={k:v for k,v in r.items() if k in SAVED}
        elif m.removesuffix('sp') in LOAD|STORE:
            mem=op[-1]
            if mem.type==RISCV_OP_MEM:base=ins.reg_name(mem.mem.base);disp=mem.mem.disp
            else:base=reg(-1);disp=op[-2].imm
            addr=(r[base]+disp)&MASK if base in r else None
            if addr is None:unknown.add(pc)
            elif PAGE<=addr<PAGE+4096:hits.add((pc,'r' if m.removesuffix('sp') in LOAD else 'w',addr-PAGE))
            if m.removesuffix('sp') in LOAD:update(0,None)
        elif m in ('lui','auipc'):update(0,(op[-1].imm<<12)+(pc if m=='auipc' else 0))
        elif m in ('li','mv'):update(0,val(-1))
        elif m in ('add','addi','addi16sp','sub','slli','srli','and','andi','or','ori','xor','mul'):
            a,b=val(-2),val(-1)
            if a is None or b is None:update(0,None)
            else:
                fn={'add':int.__add__,'addi':int.__add__,'addi16sp':int.__add__,'sub':int.__sub__,
                    'slli':int.__lshift__,'srli':int.__rshift__,'and':int.__and__,'andi':int.__and__,
                    'or':int.__or__,'ori':int.__or__,'xor':int.__xor__,'mul':int.__mul__}[m]
                update(0,fn(a,b))
        elif m in ('neg','seqz','sltiu'):update(0,None)
        elif m not in ('nop','fence'):raise ValueError(f'Unclassified operation {m} at {pc:#x}')
        transfer(pc+ins.size)
    return dict(root=root,lane=lane,states=len(initial),hits=sorted(hits),calls=sorted(calls),
                unresolved_memory_sites=sorted(unknown),flow_exits=sorted(exits))


def audit(selected,candidate):
    stock=ORIG.read_bytes();source=GHD.read_text()
    need(digest(stock)=='e743d1b59a9ca6d043e38ff71075e8d28702a104b94abb17a4035514efda4643' and
         sha(GHD)=='08b3cf7e1da9a7e2ce39a184bedb74e271397be4425707070764de5f86059a5e','Wrong original or Ghidra export')
    gh=sorted({int(x,16) for x in re.findall(r'^ram:([0-9a-f]+) lui \w+,0x1ec0d$',source,re.M)})
    orig,sel,prop=(roots(b) for b in (stock,selected,candidate))
    need(len(orig)==16 and orig==gh and sel==orig+[BASE+0x47282] and prop==sel+[ENTRY+24] and
         stock[0xf638:END-BASE]==selected[0xf638:END-BASE] and digest(candidate[ENTRY-BASE:ENTRY-BASE+308])==BODY,
         'Different page root set or analyzed function')
    rows=[walk(selected,k) for k in sel]+[walk(candidate,ENTRY+24,g) for g in (0,1)]
    direct=BR|{'j','jal'}
    calls=[]
    for src,m,dst in re.findall(r'^ram:([0-9a-f]+) (\S+) [^\n]*?(0x[0-9a-f]+)\s*$',source,re.M):
        src,dst=int(src,16),int(dst,16)
        if m.removeprefix('c.') in direct and not SITE<=src<END and SITE<=dst<END:calls.append((src,m,dst))
    expected=[(BASE+off,'jal',SITE) for off in (0xa570,0xe6fa,0xe7da)]
    need(calls==expected,'Unexpected Ghidra direct caller or alternate entry')
    dec=Cs(CS_ARCH_RISCV,CS_MODE_RISCV32|CS_MODE_RISCVC);dec.detail=True;dec.skipdata=True
    for src,_,dst in calls:
        off=src-BASE
        need(stock[off:off+4]==selected[off:off+4]==candidate[off:off+4],'Different native call')
        ins=next(dec.disasm(candidate[off:off+4],src));need(ins.mnemonic=='jal' and src+ins.operands[-1].imm==dst,
                                                          'Ghidra call not in the actual loader bytes')
    addon=[];spans=[(s['start'],s['end']) for s in get(i['RAW']/'manifest.json')['sections'] if s['flags']&4]
    for lo,hi in [*spans,(ENTRY,ENTRY+308)]:
        for pc,size,m,args in dec.disasm_lite(candidate[lo-BASE:hi-BASE],lo):
            if m.removeprefix('c.') not in direct:continue
            off=int(args.rsplit(',',1)[-1].strip(),0);dst=pc+off
            if SITE<=dst<END:addon.append((pc,m,dst))
    need(not addon,'Additional directly decoded entry to the displaced routine')
    def offsets(sub,key):return sorted({off for row in sub for _,rw,off in row['hits'] if rw==key})
    need(offsets(rows[:17],'w')==[0xac,0xbc,0x188,0x198] and offsets(rows[:17],'r')==
         [0xa0,0xa4,0xb0,0xb4,0x180,0x188,0x190,0x198] and all(
         offsets([rows[17+g]],'w')==[0x188+16*g] and offsets([rows[17+g]],'r')==sorted([0x180,0x190,0x188+16*g])
         for g in (0,1)), 'Unexpected known constant register accesses')
    return dict(original=digest(stock),ghidra=sha(GHD),functions=source.count('\nFUNCTION '),roots=dict(stock=orig,selected=sel,candidate=prop),
                replaced_body_still_stored=[pc for pc in sel if SITE<=pc<END],stock_and_selected_writes=offsets(rows[:17],'w'),
                records=rows,tracked_irq_offsets=[0x30,0x34,0x38],physical_irq=False,indirect_absence_proved=False,
                stock_listing_direct_callers=calls,scanned_linked_executable_regions=len(spans)+1,extra_direct_targets=addon,
                indirect_caller_absence_proved=False)

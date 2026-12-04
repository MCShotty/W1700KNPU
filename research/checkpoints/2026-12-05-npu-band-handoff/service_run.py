"""Execute a complete ordinary input-ring service, real pop, real band writer and real index publication."""
import argparse
from collections import Counter
from hashlib import sha256
import json
import struct
from unicorn import Uc,UC_ARCH_RISCV,UC_MODE_RISCV32,UC_PROT_READ,UC_PROT_WRITE,UC_PROT_EXEC
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ
from unicorn import riscv_const as rv

import forward_pair as full
import handoff_pair as base
from handoff_pair import HERE,BASE,need,get,sha,digest

X=[getattr(rv,"UC_RISCV_REG_X"+str(i)) for i in range(32)]
PC=rv.UC_RISCV_REG_PC;RAM,GP=0x3e900000,0x3e9013a8
SRC,TAB,STACK,END=0x46000000,0x46200000,0x46400000,0x46510000
OUT=(0x46600000,0x46610000);TXWI=(0x46800000,0x46900000);REG=(0x47a00000,0x47a01000)
MASK=(511,1023);TARGETS=(0x3e9021ec,0x3e90459c);HEADERS=(0x3e901f38,0x3e902abc)
CURS=(0x3e903978,0x3e9021f4);PORTS=(0x3e904700,0x3e9046fc)
STATS=(RAM+0x3000,RAM+0x3200,RAM+0x3400);STAT_PTR=(RAM+0x1f04,RAM+0x1f18,RAM+0x1f08)
POOL=0x93000000;LOCK=0x1ec03000;RXREG=0x1fb50908;SRC_CURSOR=GP+0x3d4;SP=STACK+0x3e00
RX,POP,LOGGER=0x84009da4,0x84004c16,0x840048f4;HART=2;ABI=(2,3,4,8,9,*range(18,28))
CALLS={0x84009e74:("pop",0),0x84009eb6:("forward",5),0x84009f58:("publish",2),0x84009f9e:("publish",2)}
# Input ring, outgoing band, first input index, first band index, ready inputs, budget, free IDs.
SCENES={
    "idle":(0,0,13,17,0,9,8), "no-free":(1,1,1023,1023,1,1,0),
    "one-native-fields":(0,0,11,37,1,1,3), "cross-band-wrap":(1,0,1023,511,1,1,2),
    "other-cross-band":(0,1,1019,1021,5,4,7), "partial-seven":(1,1,1019,1020,7,9,9),
    "exact-eight":(0,0,1019,508,8,8,9), "one-after-batch":(1,1,1019,1020,9,9,10),
    "two-batches":(0,1,1022,1017,16,16,18), "refusal-on-eighth":(1,0,1021,509,10,10,7),
    "refusal-after-batch":(0,0,0,1,12,12,8), "capped-budget":(1,1,995,1000,130,147,140),
}


def packet_meta(k,band):
    field=(0x7ff,0x42,0,0x11)[k%4]
    return (((3+k)%16)<<26)|(band<<25)|(field<<14)|9, (((0xc2+5*k)&255)<<24)|0x12345


def run_case(image,kind,scene,observer=None,delay=None):
    ring,band,start,band_start,owned,budget,free=SCENES[scene]
    outputs,headers,registers=OUT,TXWI,REG
    dsize=(0x4000,0x4000);hsize=(0x20000,0x20000)
    fn=full.TARGET if kind=="full" else base.FORWARD
    pub=base.ORIGINAL if kind=="w22" else base.PUBLISH
    u=Uc(UC_ARCH_RISCV,UC_MODE_RISCV32)
    u.mem_map(BASE,(len(image)+4095)&~4095,UC_PROT_READ|UC_PROT_EXEC);u.mem_write(BASE,image)
    data_ranges=sorted(((RAM,0x6000),(SRC,0x10000),(TAB,4096),(STACK,0x4000),(LOCK,4096),(RXREG&~4095,4096),
                        *((q,16) for q in registers),*zip(outputs,dsize),*zip(headers,hsize)))
    need(all(a+n<=b for (a,n),(b,_) in zip(data_ranges,data_ranges[1:])),"Configured storage intervals overlap")
    pages={p for a,n in data_ranges for p in range(a&~4095,(a+n+4095)&~4095,4096)}
    for page in sorted(pages):u.mem_map(page,4096,UC_PROT_READ|UC_PROT_WRITE)
    u.mem_map(END,4096,UC_PROT_EXEC|UC_PROT_READ)
    def put(a,v,n=4):u.mem_write(a,v.to_bytes(n,"little"))
    def read(a,n=4):return int.from_bytes(u.mem_read(a,n),"little")
    def reg(i):return u.reg_read(X[i])
    src=bytearray(b"\x73"*0x10000)
    for i in range(2048):struct.pack_into("<II",src,i*32+4,0x800,POOL+2048*i)
    for k in range(owned):
        ix=(start+k)%1024;off=(ring*1024+ix)*32;m0,m2=packet_meta(k,band)
        struct.pack_into("<I",src,off+4,0x80000000|((67+19*k)%1500+1))
        struct.pack_into("<I",src,off+16,m0);struct.pack_into("<I",src,off+24,m2)
    u.mem_write(SRC,bytes(src))
    out=[bytearray(b"\x49"*n) for n in dsize];record=[bytearray(b"\xa5"*n) for n in hsize]
    for b in (0,1):
        for j in range(MASK[b]+1):struct.pack_into("<I",out[b],16*j+4,0x80000000)
        u.mem_write(outputs[b],bytes(out[b]));u.mem_write(headers[b],bytes(record[b]))
        for a,value,n in ((TARGETS[b],outputs[b],4),(HEADERS[b],headers[b],4),(PORTS[b],registers[b],4),(CURS[b],band_start if b==band else 29,2),
                          (RAM+0x1f28+b*4,SRC+0x8000*b,4),(SRC_CURSOR+b*4,start if b==ring else 23,4),
                          (registers[b]+8,0xf00dcafe,4),(registers[b]+12,77+b,4),(RXREG+16*b,0x71551715,4)):
            put(a,value,n)
    for i in range(3):put(STAT_PTR[i],STATS[i])
    cur=250;limit=256
    for i in range(limit):put(TAB+2*i,4096+i,2)
    for a,val,n in ((RAM+0x2ab8,POOL,4),(RAM+0x1bb4,cur,2),(RAM+0x1bb8,0x93,4),(GP-0x7e8,limit,4),(GP+0x7dc,TAB,4),
                    (GP+0x7ec,(cur+free+1)%limit,2),(LOCK+19*4,0x10200,4),(RAM+0x46d4,0xfffffffd,4)):
        put(a,val,n)
    for i in range(1,32):u.reg_write(X[i],0x123a0000+17*i)
    u.reg_write(X[1],END);u.reg_write(X[2],SP);u.reg_write(X[3],GP);u.reg_write(X[10],ring);u.reg_write(X[11],budget)
    saved=[reg(i) for i in ABI]
    ordered=[];typed=[];calls=[];indices=[];pub_order=[];active={};state={"caller_sp":None,"band_ptr":None}
    if delay:delay.prepare(u,ring,band,start,band_start,kind)
    def track(k,pc,*args):
        if observer is not None:typed.append((k,pc,*args))
    def code(vm,pc,n,_):
        if pc==RX:
            track("entry",pc,[reg(10),reg(11)]);return
        if pc in CALLS:
            label,arity=CALLS[pc]
            argv=[reg(10+i) for i in range(arity)]
            need(not active,"Nested outer service call")
            active.update(label=label,link=pc+4,sp=reg(2),regs=[reg(i) for i in ABI],entered=False)
            if label=="forward":state["band_ptr"]=reg(14)
            if label=="publish":pub_order.append([reg(10),reg(11)])
            track("call",pc,{"pop":POP,"forward":fn,"publish":pub}[label],argv)
            ordered.append(["call",label,pc,*argv]);calls.append([label,pc,*argv]);return
        if pc in (POP,fn,pub):
            expect={POP:"pop",fn:"forward",pub:"publish"}[pc]
            need(active.get("label")==expect and reg(1)==active["link"] and reg(2)==active["sp"],"Call target, return or frame differs")
            active["entered"]=True
            if pc==POP:
                need(int.from_bytes(image[pc-BASE:pc-BASE+4],"little")==0xf1402673,"Different read-only hart input")
                vm.reg_write(X[12],HART);vm.reg_write(PC,pc+4)
            return
        if pc==LOGGER:
            need(delay is not None and active.get("label")=="forward","Unexpected diagnostic")
            delay.diagnostic([reg(i) for i in (10,11,12)])
            vm.reg_write(X[10],0);vm.reg_write(PC,reg(1));return
        if pc in (a+4 for a in CALLS):
            need(active.get("entered") and pc==active["link"] and [reg(i) for i in ABI]==active["regs"],"Call did not preserve service ABI")
            ordered.append(["returned",active["label"],reg(10)]);active.clear();return
        if pc==0x84009f12 or (kind=="w22" and pc in (0x84004cb2,0x84004cca,0x8400f45e,0x8400f1ca,0x8400f1d2,0x8400f1e8)):
            track("return",pc,reg(1),reg(10));return
    pcs={RX,POP,fn,pub,LOGGER,*CALLS,*(a+4 for a in CALLS),0x84009f12}
    if kind=="w22":pcs.update((0x84004cb2,0x84004cca,0x8400f45e,0x8400f1ca,0x8400f1d2,0x8400f1e8))
    for pc in pcs:u.hook_add(UC_HOOK_CODE,code,begin=pc,end=pc)
    def mem(vm,op,a,n,value,_):
        isread=op==UC_MEM_READ;pc=vm.reg_read(PC);direction="r" if isread else "w"
        if STACK<=a<STACK+0x4000 and a!=SP-69:return
        # Plain allocated emulator storage, not an extra device-register read.
        if delay and isread:delay.before_read(vm,a,n,pc)
        val=read(a,n) if isread else value&((1<<(8*n))-1)
        if not isread and a in (RXREG+16*ring,registers[band]+8):indices.append([a,val])
        ordered.append([direction,a,n,val]);track(direction,pc,a,n,val)
        if delay:delay.seen(direction,a,n,val,pc)
    # Do not include private stack slots or immutable new ELF constant loads in external effects.
    for lo,size in ((RAM,0x6000),(SRC,0x10000),(TAB,4096),(LOCK,4096),(RXREG&~4095,4096),*((q,16) for q in registers),
                    (SP-69,1),*zip(outputs,dsize),*zip(headers,hsize)):
        u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,mem,begin=lo,end=lo+size-1)
    if delay:delay.install(u,image,fn,reg)
    u.emu_start(RX,END,count=2000000)
    if delay and delay.stopped:
        need(u.reg_read(PC)==delay.stopped and active.get("label")=="forward" and not indices,"Wrong pending frontier")
        return dict(partial=True,events=len(ordered),ordered=digest(json.dumps(ordered,separators=(",",":")).encode()),
                    calls=calls,indices=indices,delay=delay.report(),source_cursor_advanced=read(SRC_CURSOR+ring*4)!=start,
                    source_slot_rearmed=read(SRC+ring*0x8000+start*32+4)==0x800,allocated_cursor=read(RAM+0x1bb4,2),
                    band_cursor=read(CURS[band],2),outer_owner_word=read(outputs[band]+16*band_start+4),
                    tx_unchanged=all(bytes(u.mem_read(headers[b],len(record[b])))==record[b] for b in (0,1)))
    need(u.reg_read(PC)==END and not active and saved==[reg(i) for i in ABI],"Service did not return intact")
    accepted=min(owned,min(budget,128),free)
    count=accepted+int(owned>accepted and min(budget,128)>accepted and free==accepted)
    need(reg(10)==int(count>0) and read(SRC_CURSOR+4*ring)==(start+count)%1024 and
         read(RAM+0x1bb4,2)==(cur+accepted)%limit and read(RAM+0x46d4)==(0xfffffffd+count-accepted)&0xffffffff,"Wrong consumer state")
    band_cur=band_start;expected_calls=[];expected_indices=[];packets=[]
    for k in range(count):
        ix=(start+k)%1024;off=(ring*1024+ix)*32
        _,packet=struct.unpack_from("<II",src,off+4)
        length=struct.unpack_from("<I",src,off+4)[0]&0xffff
        struct.pack_into("<I",src,off+4,0x800)
        if k<accepted:
            ticket=4096+(cur+k)%limit
            struct.pack_into("<I",src,off+8,((POOL+(ticket<<11))&0x3fffffff)|0x80000000)
            old=(packet-POOL)>>11;m0,m2=packet_meta(k,band);field=(m0>>14)&0x7ff;off2=band_cur*128
            packed=[(0x24,0x210000|(((m0>>26)&15)<<8)|((m2>>24)&127)),(0x20,((old<<16)|0x180|((m2>>31)<<2))&0xffffffff),
                    (0x28,0x0fff0008 if field==0x7ff else (field<<16)|8),(0x30,packet),(0x34,length&0xfff)]
            for displacement,val in packed:struct.pack_into("<I",record[band],off2+displacement,val)
            struct.pack_into("<III",out[band],band_cur*16,(headers[band]+off2)&0x1fffffff,0x40800000,0)
            packets.append([ix,old,ticket,band_cur]);band_cur=(band_cur+1)&MASK[band]
        if (k+1)%8==0 or k+1==count:
            successes=min(accepted,k+1)-((k//8)*8)
            expected_indices.append([RXREG+16*ring,ix])
            if successes>0 or (k+1)%8==0:
                expected_indices.append([registers[band]+8,band_cur]);expected_calls.append([band,successes])
    need(indices==expected_indices and pub_order==expected_calls,"Wrong outer batch/publication chronology: "+str(indices))
    need(bytes(u.mem_read(SRC,len(src)))==src and read(CURS[band],2)==band_cur and
         all(bytes(u.mem_read(outputs[i],len(out[i])))==out[i] and bytes(u.mem_read(headers[i],len(record[i])))==record[i] for i in (0,1)),
         "Incorrect ring/record fields or unrelated storage changed")
    if observer is not None:observer(typed)
    return dict(partial=False,rx_ring=ring,band=band,read_slots=count,forwarded=accepted,refused=count-accepted,
                pop_calls=sum(c[0]=="pop" for c in calls),forward_calls=sum(c[0]=="forward" for c in calls),returned=reg(10),
                indices=indices,publisher_arguments=pub_order,final_source=(start+count)%1024,final_band=band_cur,
                packets_sha256=digest(json.dumps(packets,separators=(",",":")).encode()),first_packet=packets[:1],last_packet=packets[-1:],
                events=len(ordered),ordered=digest(json.dumps(ordered,separators=(",",":")).encode()),
                rings=digest(b"".join([src,*out,*record])),delay=delay.report() if delay else None)


def images():
    a,b=base.views(),full.views();need(a["child"]==b["parent"],"Different shared publication")
    return {"w22":a["parent"][0],"publisher":a["child"][0],"full":b["child"][0]}


def run():
    raw=images();rows={}
    for scene in SCENES:
        results={k:run_case(image,k,scene) for k,image in raw.items()}
        need(results["w22"]==results["publisher"]==results["full"],"Different ordinary band handoff: "+scene)
        rows[scene]=results["full"]
    return dict(pair=sha(HERE/"PAIR.json"),full_pair=sha(HERE/"FULL_PAIR.json"),cohorts={k:digest(v) for k,v in raw.items()},
                cases=rows,physical=False,irq_synthesized=False,engine_retirement_observed=False,
                scope="Public service invoked on isolated, legitimately available ring fixtures; original pop and nested handoff/publisher execute. Synthetic storage/hart identity, not admission or packet delivery.")


if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--write",action="store_true");a=p.parse_args()
    r=run();s=json.dumps(r,sort_keys=True,indent=2)+"\n";dest=HERE/"SERVICE.json"
    if a.write:dest.write_text(s)
    else:need(dest.read_bytes()==s.encode(),"Different full service evidence")
    print(len(r["cases"]),"complete three-image service schedules; nested real pop/writer/publisher and exact ordered effects")

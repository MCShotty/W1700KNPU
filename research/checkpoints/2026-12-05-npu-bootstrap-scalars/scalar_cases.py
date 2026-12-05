"""Standalone nominal Boolean value semantics in isolated RV32 RAM, never a firmware request or device."""
import argparse
import json
import struct
from unicorn import Uc,UC_ARCH_RISCV,UC_MODE_RISCV32,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_PROT_READ,UC_PROT_WRITE,UC_PROT_EXEC
import scalar_pair as p
from scalar_pair import HERE,BASE,get,need,digest,sha
from scalar_trace import FIELD
from return_run import X,PC

STOP=0x86000000;STACK=0x68000000;TOP=STACK+0x1f00
CALLS=(("band0",0),("force",0),("force",1),("band0",1),("force",1),("force",0))
LITERALS={0x8400dcc6+0xe000+0x492:"wifi_mail_set_wait_npu_band0_on_cpu_wrapper",0x8400dcce+0xf000-0x246:"%s L%d not support on eagle\n",
          0x8400daec+0xf000-0x138:"false",0x8400daf6+0xf000-0x14a:"true",0x8400dafe+0xf000-0x142:"isForceToCpu=%s\n"}

def run(code,side,initial,seed):
    u=Uc(UC_ARCH_RISCV,UC_MODE_RISCV32);b=get(HERE/"PAIR.json")["build"];ranges=list(p.PUBLIC.values())
    if side=="child":ranges.extend((v["pc"],v["bytes"]) for k,v in b["sections"].items() if k in (".sc_routes",".sc_text"))
    area={};perms={}
    def load(addr,data,perm):
        for j,x in enumerate(data):
            a=addr+j;page=a&~4095
            if page not in area:area[page]=bytearray(4096);perms[page]=perm
            need(perms[page]==perm,"Unexpected alias");area[page][a-page]=x
    for pc,n in ranges:load(pc,code[pc-BASE:pc-BASE+n],UC_PROT_READ|UC_PROT_EXEC)
    for pc,value in LITERALS.items():
        v=value.encode()+b"\0";need(code[pc-BASE:pc-BASE+len(v)]==v,"Unexpected native literal")
        load(pc,v,UC_PROT_READ)
    diag=p.prev.DIAG;load(diag,bytes.fromhex("67800000"),UC_PROT_READ|UC_PROT_EXEC)
    for addr,data in area.items():u.mem_map(addr,4096);u.mem_write(addr,bytes(data));u.mem_protect(addr,4096,perms[addr])
    bank=FIELD&~4095;u.mem_map(bank,4096,UC_PROT_READ|UC_PROT_WRITE);base=bytearray([0x96])*4096;base[FIELD-bank]=initial;u.mem_write(bank,bytes(base))
    u.mem_map(STACK,8192,UC_PROT_READ|UC_PROT_WRITE);u.mem_write(STACK,b"\x5a"*8192)
    u.mem_map(STOP,4096,UC_PROT_EXEC|UC_PROT_READ)
    for i in range(1,32):u.reg_write(X[i],(seed+i*0x1616161)&0xffffffff)
    u.reg_write(X[2],TOP)
    accesses=[];notices=[];state={"name":"","water":TOP};rows=[]
    def reg(i):return u.reg_read(X[i])&0xffffffff
    def code_obs(vm,pc,n,_):
        if pc==diag:
            name=state["name"];need(reg(10) in LITERALS and reg(11) in LITERALS,"Not a retained literal")
            notices.append(dict(format=LITERALS[reg(10)],argument=LITERALS[reg(11)],line=reg(12) if name=="band0" else None,link=reg(1)))
            # Same modeled integer success as the cold logger; the read-only RET executes normally.
            u.reg_write(X[10],0)
        else:need(any(lo<=pc and pc+n<=lo+sz for lo,sz in ranges),"Escaped the bounded scalar code")
    u.hook_add(UC_HOOK_CODE,code_obs)
    def access(vm,op,a,n,v,_,write):
        if STACK<=a and a+n<=STACK+8192:
            if write:state["water"]=min(state["water"],a)
            return
        if bank<=a<bank+4096:
            need(a==FIELD and n==1,"Adjacent RAM byte touched")
            prior=vm.mem_read(a,1)[0];new=v&255 if write else prior
            accesses.append(dict(op="write" if write else "read",prior=prior,value=new,pc=vm.reg_read(PC)));return
        need(not write and any(start<=a<a+n<=start+len(value)+1 for start,value in LITERALS.items()),"Unexpected scalar data access")
    u.hook_add(UC_HOOK_MEM_READ,lambda *args:access(*args,False));u.hook_add(UC_HOOK_MEM_WRITE,lambda *args:access(*args,True))
    original=initial
    for name,value in CALLS:
        state.update(name=name,water=TOP);accesses.clear();notices.clear()
        u.reg_write(X[1],STOP);u.reg_write(X[10],value)
        u.emu_start(p.PUBLIC[name][0],STOP,count=450)
        need(u.reg_read(PC)==STOP and reg(2)==TOP and reg(1)==STOP and len(notices)==1,"Wrong standalone public return")
        notice=notices[0];want=original if name=="band0" else value
        if name=="force":
            need([(v["op"],v["prior"],v["value"]) for v in accesses]==[("write",original,value)]+[("read",value,value)]*3,"Incorrect four ordered accesses")
            need(notice["argument"]==("true" if value else "false") and notice["link"]==0x8400db0a,"Wrong nominal diagnostic")
        else:need(not accesses and notice["line"]==0x232b and notice["link"]==STOP,"Band notice unexpectedly changed state")
        control=bytearray(base);control[FIELD-bank]=want;need(bytes(u.mem_read(bank,4096))==control,"Changed scalar RAM neighbor")
        rows.append(dict(function=name,value=value,before=original,after=want,accesses=list(accesses),notice=notice,private_stack_bytes=TOP-state["water"],
                         registers=digest(struct.pack("<32I",*[reg(i) for i in range(32)]))))
        original=want
    return rows

def compare():
    ims=p.views();sides={}
    for side in ("parent","child"):
        sides[side]=[dict(initial=i,seed=s,rows=run(ims[side][0],side,i,s)) for i,s in ((0,0x150011),(1,0x340033),(1,0x670071))]
    for left,right in zip(sides["parent"],sides["child"],strict=True):
        for a,b in zip(left["rows"],right["rows"],strict=True):
            def observable(row):return {k:([dict(op=v["op"],prior=v["prior"],value=v["value"]) for v in x] if k=="accesses" else x) for k,x in row.items() if k!="private_stack_bytes"}
            need(observable(a)==observable(b),"Different public Boolean result")
    return dict(schema="w30-isolated-boolean/v1",pair=sha(HERE/"PAIR.json"),cohorts=sides,programs_per_image=3,calls_per_program=len(CALLS),
                modeled_diagnostic=True,mailbox=False,device=False,field_writes_between_calls=False,physical=False)

if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--write",action="store_true");a=ap.parse_args()
    r=compare();f=HERE/"SCALAR_CASES.json";s=json.dumps(r,sort_keys=True,indent=2)+"\n"
    if a.write:f.write_text(s)
    else:need(f.read_text()==s,"Different Boolean public cases")
    print("Eighteen bounded public scalar calls per image: A/B values, register results and neighbors match")

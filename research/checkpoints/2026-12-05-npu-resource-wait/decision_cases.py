"""Exercise both old/new decisions only; the returned opaque words are never used as addresses."""
import argparse
import json
import struct
from unicorn import Uc,UC_ARCH_RISCV,UC_MODE_RISCV32,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_PROT_READ,UC_PROT_WRITE,UC_PROT_EXEC
import wait_pair as p
from wait_pair import HERE,BASE,FIRST,RETRY,WAIT,SPAN,FIELD,START,need,get,sha,digest
from consumers import token,vec_hash
from return_run import X,PC

STACK=0x68000000;TOP=STACK+0x1f00
PROGRAMS=((("first",0),("retry",0),("retry",0x80),("first",0x80)),
          (("first",0x80000000),("retry",0xffffffff),("first",0),("retry",0xff00)),
          (("retry",0),("first",0x10000),("first",0x10000),("retry",0)))

def run(code,side,program,index):
    u=Uc(UC_ARCH_RISCV,UC_MODE_RISCV32);page=FIRST&~4095
    u.mem_map(page,4096);u.mem_write(page,code[page-BASE:page-BASE+4096]);u.mem_protect(page,4096,UC_PROT_READ|UC_PROT_EXEC)
    if side=="child":
        u.mem_map(START,4096);u.mem_write(START,code[START-BASE:START-BASE+54]);u.mem_protect(START,4096,UC_PROT_READ|UC_PROT_EXEC)
    bank=FIELD&~4095;u.mem_map(bank,4096);u.mem_write(bank,b"\x5a"*4096);u.mem_map(STACK,8192,UC_PROT_READ|UC_PROT_WRITE);u.mem_write(STACK,b"\xa6"*8192)
    for i in range(1,32):u.reg_write(X[i],(0x7462a91b*(i+1)+71891*index)&0xffffffff)
    u.reg_write(X[8],FIELD);u.reg_write(X[2],TOP);reads=[];stacks=[];reached=[];entries=[]
    def vec():return [u.reg_read(x)&0xffffffff for x in X]
    def at(vm,pc,n,_):
        if pc in (WAIT,SPAN):reached.append(pc);vm.emu_stop();return
        permitted=(FIRST<=pc<FIRST+4 or RETRY<=pc<RETRY+4 or side=="child" and START<=pc<START+54)
        need(permitted,"Left isolated predicate code");entries.append(pc)
    u.hook_add(UC_HOOK_CODE,at)
    def access(vm,op,a,n,v,_,write):
        if STACK<=a and a+n<=STACK+8192:
            if write:stacks.append([a-TOP,n])
            return
        need(not write and a==FIELD and n==4,"Non-scalar access or declaration write");reads.append(vm.reg_read(PC))
    u.hook_add(UC_HOOK_MEM_READ,lambda *args:access(*args,False));u.hook_add(UC_HOOK_MEM_WRITE,lambda *args:access(*args,True))
    rows=[]
    for k,v in program:
        u.mem_protect(bank,4096,UC_PROT_READ|UC_PROT_WRITE);u.mem_write(FIELD,struct.pack("<I",v));u.mem_protect(bank,4096,UC_PROT_READ)
        u.reg_write(X[1],RETRY if k=="retry" else (0x75000000+4*index));before=vec();pc=p.SITES[k][0];reads.clear();stacks.clear();reached.clear();entries.clear()
        u.emu_start(pc,0,count=40);after=vec();expected=before.copy();expected[15]=v
        need(reached==[SPAN if v else WAIT] and u.reg_read(PC)==reached[0] and after==expected,"Incorrect outcome or GPR effects")
        need(reads==[pc if side=="parent" else START+48] and stacks==([] if side=="parent" else [[-4,4],[-8,4]]),"Wrong read count or private stack use")
        page_data=bytes(u.mem_read(bank,4096));off=FIELD-bank;need(page_data[:off]==b"\x5a"*off and page_data[off:off+4]==struct.pack("<I",v) and page_data[off+4:]==b"\x5a"*(4092-off),"Unexpected byte change")
        rows.append(dict(site=k,token=token(v),nonzero=bool(v),start=pc,join=reached[0],before=vec_hash(before),after=vec_hash(after),
                         reads=reads.copy(),stack_writes=stacks.copy(),instructions=len(entries)))
    return rows

def cases():
    ims=p.views();sides={side:[run(ims[side][0],side,sequence,i) for i,sequence in enumerate(PROGRAMS)] for side in ("parent","child")}
    for a,b in zip(sides["parent"],sides["child"],strict=True):
        for x,y in zip(a,b,strict=True):
            keep=("site","start","token","nonzero","join","before","after");need(all(x[k]==y[k] for k in keep),"Different bounded decision")
    return dict(schema="w31-opaque-predicate/v1",pair=sha(HERE/"PAIR.json"),cohorts=sides,programs=3,calls_per_program=4,stopped_before_continuation=True,
                declaration_read_only_during_execution=True,device=False,mailbox=False,physical=False)

if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--write",action="store_true");a=ap.parse_args()
    r=cases();f=HERE/"CASES.json";s=json.dumps(r,sort_keys=True,indent=2)+"\n"
    if a.write:f.write_text(s)
    else:need(f.read_text()==s,"Different isolated predicate cases")
    print("Twelve isolated read/decision calls per image; both entry points cover zero and nonzero, and every native continuation is a stop")

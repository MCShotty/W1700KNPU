"""Run the linked startup setup with the actual native or reconstructed pop, no scripted pop replies."""
import argparse
import json
import struct
from unicorn import Uc, UC_ARCH_RISCV, UC_MODE_RISCV32, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn import UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn import riscv_const as rv

from buffer_pair import HERE,BASE,ORIGINAL,TARGET,CALL,views,get,sha,digest,need
from shared_pop import X,GP,CUR,SEL,STP,RAM,PORT,TAB,STACK,END

DESC, POOL, SETUP, FILLED, FAILED = 0x46220000,0x91400000,0x84055b46,RAM+0x46dc,RAM+0x46d4
N = 2048
# Start, count of occupied entries, optional representational sentinel, optional statistics.
SCENES = {"all-available":(0,2048,None,True), "empty":(0,0,None,False), "one-before-boundary":(17,1,None,True),
          "ring-one-only":(3100,1024,None,False), "wrap-mid-ring":(8150,1900,None,True),
          "occupied-ffff":(8189,6,3,True)}


def run_case(code, entry, scene):
    cur, occupied, sentinel, stats = SCENES[scene]
    limit = 8192
    boundary = (cur + occupied + 1) % limit
    u=Uc(UC_ARCH_RISCV,UC_MODE_RISCV32)
    u.mem_map(BASE,(len(code)+4095)&~4095,UC_PROT_READ|UC_PROT_EXEC)
    u.mem_write(BASE,code)
    u.mem_map(END,4096,UC_PROT_READ|UC_PROT_EXEC)
    for addr,length in ((RAM,0x6000),(PORT,4096),(TAB,0x5000),(DESC-4096,0x12000),(STACK,0x2000),(0x1fb50000,0x6000)):
        u.mem_map(addr,length,UC_PROT_READ|UC_PROT_WRITE)
    u.mem_write(DESC-4096,b"\xa5"*0x12000)
    table = [i for i in range(limit)]
    if sentinel is not None:table[(cur+sentinel)%limit]=0xffff
    u.mem_write(TAB,struct.pack("<8192H",*table))
    read=lambda a,n:int.from_bytes(u.mem_read(a,n),"little")
    write=lambda a,n,x:u.mem_write(a,x.to_bytes(n,"little"))
    for a,n,x in ((CUR,2,cur),(GP-0x7e8,4,limit),(GP+0x7ec,2,boundary),(GP+0x7dc,4,TAB),
                  (GP+0x7f0,4,0xfffffff0),(SEL,4,19),(STP,4,RAM+0x3000 if stats else 0),
                  (RAM+0x2ab8,4,POOL),(FILLED,4,0xfffffff9),(FAILED,4,0xfffffff7)):
        write(a,n,x)
    for i in range(1,32):u.reg_write(X[i],0x1bee0100+i*13)
    u.reg_write(X[1],END);u.reg_write(X[2],STACK+0x1e00);u.reg_write(X[3],GP)
    saved=[u.reg_read(X[i]) for i in (2,3,4,8,9,*range(18,28))]
    pops=[]; cursors=[]; events=[]; published=[]; diagnostics=[]; state={"start":False,"open":False,"getter":0}
    def at(vm,pc,size,_):
        reg=lambda i:vm.reg_read(X[i])
        if pc==0x84005200:
            need(reg(10)==0x182 and state["getter"]==0,"Unexpected modeled ring-base request")
            state["getter"]+=1
            vm.reg_write(X[10],DESC);vm.reg_write(rv.UC_RISCV_REG_PC,reg(1))
        elif pc==0x840048f4:
            need(reg(11)==0xffffffff and reg(12)==(len(pops)-1)%1024,"Unexpected refusal diagnosis")
            diagnostics.append(len(pops)-1)
            vm.reg_write(X[10],0);vm.reg_write(rv.UC_RISCV_REG_PC,reg(1))
        elif pc==CALL:
            need(not state["open"] and reg(25)==entry,"Wrong true pop call")
            state["start"]=True
        elif pc==entry:
            need(state["start"] and reg(1)==CALL+2,"Not the caller's genuine return")
            state["open"]=True;state["start"]=False
        else:
            need(state["open"],"Pop return without entry")
            state["open"]=False;pops.append(reg(10));events.append(["result",len(pops)-1,reg(10)])
    for pc in (0x84005200,0x840048f4,CALL,entry,CALL+2):
        u.hook_add(UC_HOOK_CODE,at,begin=pc,end=pc)
    def memory(vm,op,a,n,value,_):
        value &= (1<<(8*n))-1
        if a==CUR:
            need(state["open"] and n==2,"Cursor write outside pop");cursors.append(value)
        elif a in (FILLED,FAILED):
            events.append(["filled" if a==FILLED else "failed",len(pops)-1,value])
        elif DESC<=a<DESC+0x10000:
            ix,o=divmod(a-DESC,32)
            need(n==4 and o in (4,8) and ix==len(pops)-1,"Unexpected descriptor write")
            events.append(["ptr" if o==8 else "meta",ix,value])
        elif a in (0x1fb50908,0x1fb5090c,0x1fb50918,0x1fb5091c):
            published.append([len(pops),a,value])
    for lo,hi in ((CUR,CUR+1),(FAILED,FILLED+3),(DESC,DESC+0xffff),(0x1fb50908,0x1fb5091f)):
        u.hook_add(UC_HOOK_MEM_WRITE,memory,begin=lo,end=hi)
    u.emu_start(SETUP,END,count=700000)
    need(u.reg_read(rv.UC_RISCV_REG_PC)==END and u.reg_read(X[10])==0 and not state["open"]
         and [u.reg_read(X[i]) for i in (2,3,4,8,9,*range(18,28))]==saved,"Setup did not return intact")
    need(len(pops)==N and cursors==[(cur+i+1)%limit for i in range(occupied)],"Wrong underlying ring consumption")
    expect=[];refusals=[];accepted=fail=0
    for ix in range(N):
        expected=table[(cur+ix)%limit] if ix<occupied else 0xffff
        expected=((expected^0x8000)-0x8000)&0xffffffff
        expect.append(["result",ix,expected]);need(pops[ix]==expected,"Wrong actual pop result")
        d=DESC+ix*32
        if expected==0xffffffff:
            refusals.append(ix);fail+=1
            expect.append(["failed",ix,(0xfffffff7+fail)&0xffffffff])
            need(bytes(u.mem_read(d,32))==b"\xa5"*32,"Refused slot was modified")
        else:
            accepted+=1;ptr=((POOL+(expected<<11))&0x3fffffff)|0x80000000;meta=(0xa5a5a5a5&0x7fff0000)|0x800
            expect.extend((["ptr",ix,ptr],["filled",ix,(0xfffffff9+accepted)&0xffffffff],["meta",ix,meta]))
            need(read(d+8,4)==ptr and read(d+4,4)==meta,"Incorrect packet or metadata")
    need(events==expect and diagnostics==refusals and
         published==[[1024,0x1fb50908,1023],[1024,0x1fb5090c,0],[2048,0x1fb50918,1023],[2048,0x1fb5091c,0]],
         "Outer ownership/counter chronology differs")
    need(bytes(u.mem_read(DESC-4096,4096))+bytes(u.mem_read(DESC+0x10000,4096))==b"\xa5"*8192,"Guard damaged")
    need(read(GP+0x7f0,4)==(0xfffffff0+occupied)&0xffffffff and
         (not stats or (read(RAM+0x3050,4),read(RAM+0x3054,4))==(occupied,N-occupied)), "Wrong pop-side counters")
    return dict(pops=N,pop_consumed=occupied,caller_issued=accepted,caller_refused=fail,final_cursor=read(CUR,2),
                refused_first=refusals[:2],refused_last=refusals[-2:],counter_values=[read(FILLED,4),read(FAILED,4)],
                events=len(events),ordered=digest(json.dumps(events,separators=(",",":")).encode()),publication=published,
                full_descriptors=digest(bytes(u.mem_read(DESC,0x10000))),guards_intact=True)


def run():
    image=views();cases={}
    for name in SCENES:
        left=run_case(image["parent"][0],ORIGINAL,name)
        right=run_case(image["child"][0],TARGET,name)
        need(left==right,"Parent and child differ on "+name)
        cases[name]=left
    return dict(pair=sha(HERE/"PAIR.json"),cases=cases,pop_stub=False,physical=False,
                scope="Isolated real source-built caller and nested real pop. Only the ring-base getter and refusal logger are modeled; no IRQ or device traffic.")


if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--write",action="store_true");a=p.parse_args()
    r=run();s=json.dumps(r,sort_keys=True,indent=2)+"\n";f=HERE/"CALLER.json"
    if a.write:f.write_text(s)
    else:need(f.read_bytes()==s.encode(),"Different caller evidence")
    print(len(r["cases"]),"paired full caller schedules with real ID-pop returns and two ring publications")

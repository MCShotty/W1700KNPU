"""Two real RV32 contexts share a ring. The external exclusive-read policy is an explicit model."""
import argparse
import json
from pathlib import Path
import struct
from unicorn import Uc, UC_ARCH_RISCV, UC_MODE_RISCV32, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import riscv_const as rv

from buffer_pair import HERE, BASE, TARGET, ORIGINAL, get, views, need, digest, sha
from buffer_reset import PORT, X

RAM, TAB, STACK, END = 0x3e900000, 0x46200000, 0x46400000, 0x46510000
GP, CUR, SEL, STP = RAM+0x13a8, RAM+0x1bb4, RAM+0x1bb8, RAM+0x1f08
SAVE = (2, 3, 4, 8, 9, *range(18,28))
CASES = {
    "two-ordinary": (3, 12, 8, (0x123,0x456), True),
    "wrap-around": (7, 8, 3, (0x8001,0x332), True),
    "one-then-empty": (3, 8, 5, (0x71,0x72), False),
    "occupied-ffff-then-empty": (7, 8, 1, (0xffff,0x101), True),
    "empty": (4, 8, 5, (0x44,0x45), True),
    "signed-no-stats": (0, 8, 4, (0x8000,0x7fff), False),
}


def signed_ticket(v):
    return ((v ^ 0x8000)-0x8000) & 0xffffffff


def load_address(word, reg):
    if word & 3 == 0 and (word >> 13) & 7 == 2:  # C.LW
        offset = ((word >> 10) & 7) << 3 | ((word >> 6) & 1) << 2 | ((word >> 5) & 1) << 6
        return (reg(8 + ((word >> 7) & 7)) + offset) & 0xffffffff, 2, 8 + ((word >> 2) & 7)
    if word & 0x707f == 0x2003:  # LW
        imm = (word >> 20) ^ 0x800
        return (reg((word >> 15) & 31) + imm - 0x800) & 0xffffffff, 4, (word >> 7) & 31
    return None


def store_address(word, reg):
    if word & 3 == 0 and (word >> 13) & 7 == 6:  # C.SW
        offset = ((word >> 10) & 7) << 3 | ((word >> 6) & 1) << 2 | ((word >> 5) & 1) << 6
        return (reg(8 + ((word >> 7) & 7)) + offset) & 0xffffffff
    if word & 0x707f == 0x2023:  # SW
        imm = ((word >> 25) << 5 | ((word >> 7) & 31)) ^ 0x800
        return (reg((word >> 15) & 31) + imm - 0x800) & 0xffffffff
    return None


class SharedRing:
    def __init__(self, image, entry, harts, slot, scenario):
        self.cpu = u = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
        self.image, self.entry, self.slot = image, entry, slot
        self.context, self.saved, self.stacks = {}, {}, {}
        self.requested, self.released, self.waiting, self.returns = set(), set(), set(), {}
        self.owner, self.hart = None, None
        self.events, self.read_pcs, self.probes = [], {}, []
        self.steps = 0
        self.u32 = lambda a: int.from_bytes(u.mem_read(a,4),"little")
        u.mem_map(BASE, (len(image)+4095) & ~4095, UC_PROT_READ|UC_PROT_EXEC)
        u.mem_write(BASE,image)
        u.mem_map(END,4096,UC_PROT_READ|UC_PROT_EXEC)
        for a,n in ((RAM,0x5000),(PORT,0x1000),(TAB,0x1000),(STACK,0x10000)):
            u.mem_map(a,n,UC_PROT_READ|UC_PROT_WRITE)
            u.mem_write(a,b"\x39"*n)
        cur,limit,bound,tickets,stats = CASES[scenario]
        self.stats = RAM+0x3000 if stats else 0
        self.limit, self.bound = limit,bound
        nxt = 0 if cur+1 == limit else cur+1
        u.mem_write(TAB,struct.pack("<"+"H"*limit,*(0x1000+i for i in range(limit))))
        for a,n,val in ((CUR,2,cur),(SEL,4,slot|0x80),(GP-0x7e8,4,limit),(GP+0x7ec,2,bound),
                        (GP+0x7dc,4,TAB),(GP+0x7f0,4,0xffffffff),(TAB+2*cur,2,tickets[0]),
                        (TAB+2*nxt,2,tickets[1]),(STP,4,self.stats),(RAM+0x3050,4,0xffffffff),(RAM+0x3054,4,0xffffffff)):
            u.mem_write(a,val.to_bytes(n,"little"))
        for k,h in enumerate(harts):
            for i in range(1,32):u.reg_write(X[i],0x1a003000 + 0x1000*h + 13*i)
            sp=STACK+0x1000*(k+1)-32
            u.reg_write(X[1],END);u.reg_write(X[2],sp);u.reg_write(X[3],GP)
            u.reg_write(rv.UC_RISCV_REG_PC,entry)
            self.saved[h] = [u.reg_read(X[i]) for i in SAVE]
            self.context[h] = u.context_save()
        u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,self.mem)

    def snapshot(self):
        return bytes(self.cpu.mem_read(RAM,0x5000)) + bytes(self.cpu.mem_read(TAB,4096))

    def mem(self,u,op,a,width,value,_):
        if not (RAM <= a < RAM+0x5000 or PORT <= a < PORT+4096 or TAB <= a < TAB+4096):return
        h, off = self.hart, self.slot * 4
        reading = op == UC_MEM_READ
        v = int.from_bytes(u.mem_read(a,width),"little") if reading else value & ((1<<(8*width))-1)
        if PORT <= a < PORT+4096:
            need(width == 4, "Wrong port width")
            if a == PORT+0x180+off and not reading:
                need(h not in self.requested and v == (h<<8)|0x40, "Unexpected request")
                self.requested.add(h)
            elif a == PORT+off and reading:
                need(h in self.requested and self.owner == h, "Read retired without the modeled exclusive grant")
            else:
                need(a == PORT+0x200+off and not reading and self.owner == h and v == h<<8, "Unexpected release")
                self.released.add(h);self.owner=None
        elif a != SEL:
            need(self.owner == h,"Protected memory access outside the modeled exclusive interval")
        self.events.append([h,"read" if reading else "write",a,width,v])

    def step(self,h):
        u = self.cpu
        self.hart = h
        u.context_restore(self.context[h])
        r = lambda i:u.reg_read(X[i])
        pc = u.reg_read(rv.UC_RISCV_REG_PC)
        if pc == END:return "returned"
        word = int.from_bytes(self.image[pc-BASE:pc-BASE+4],"little")
        need(pc >= self.entry and pc < self.entry+(182 if self.entry == ORIGINAL else 144),"Outside bounded pop")
        load = load_address(word,r)
        if load and load[0] == PORT+self.slot*4:
            need(h in self.requested,"Read before request")
            self.read_pcs[h] = pc
            if self.owner != h:
                self.waiting.add(h)
                return "pending"  # Not one guest instruction or memory transaction was retired.
        if (word & 0xfffff07f) == 0xf1402073:
            u.reg_write(X[(word>>7)&31],h)
            u.reg_write(rv.UC_RISCV_REG_PC,pc+4)
            self.events.append([h,"mhartid",h])
        else:
            u.emu_start(pc,END,count=1)
            if load and load[0] == PORT+self.slot*4:
                need(u.reg_read(rv.UC_RISCV_REG_PC) == pc+load[1] and
                     (r(load[2]) == self.u32(load[0]) if load[2] else r(0) == 0), "Wrong retired read result")
                self.waiting.discard(h)
        self.steps += 1
        self.context[h] = u.context_save()
        if u.reg_read(rv.UC_RISCV_REG_PC) == END:
            need(h in self.released and [r(i) for i in SAVE] == self.saved[h],"Caller ABI or release changed")
            self.returns[h] = r(10)
            self.events.append([h,"return",r(10)])
            return "returned"
        return "advanced"

    def until(self,h,condition):
        for _ in range(90):
            s=self.step(h)
            if condition(s):return
            need(s == "advanced","Unexpected wait or return boundary")
        raise ValueError("Instruction bound reached")

    def pending_probe(self,h):
        before = self.snapshot()
        self.cpu.context_restore(self.context[h])
        regs = [self.cpu.reg_read(i) for i in (*X,rv.UC_RISCV_REG_PC)]
        n=len(self.events)
        need(self.step(h) == "pending" and len(self.events) == n and self.snapshot() == before and
             regs == [self.cpu.reg_read(i) for i in (*X,rv.UC_RISCV_REG_PC)], "Pending reader changed state")
        self.probes.append(h)

    def before_release(self,h):
        u=self.cpu;u.context_restore(self.context[h]);pc=u.reg_read(rv.UC_RISCV_REG_PC)
        word=int.from_bytes(self.image[pc-BASE:pc-BASE+4],"little")
        return store_address(word,lambda i:u.reg_read(X[i])) == PORT+0x200+self.slot*4 and self.owner==h

    def grant(self,h):
        need(self.owner is None and h in self.waiting and h not in self.released,"Invalid modeled grant")
        self.owner=h
        self.cpu.mem_write(PORT+4*self.slot,((1<<16)|(h<<8)|1).to_bytes(4,"little"))
        self.events.append([h,"model-grant"])


def run_case(code,entry,harts,order,slot,scenario,cut,observer=None):
    m=SharedRing(code,entry,harts,slot,scenario)
    before=m.snapshot()
    for h in harts:m.until(h,lambda x:x == "pending")
    need(m.snapshot()==before and not m.returns and not m.released,"Requests changed ring before a grant")
    for h in harts:m.pending_probe(h)
    cur,limit,bound,_,_=CASES[scenario]
    successes=empties=0;expected_returns={}
    for i,h in enumerate(order):
        if cut=="both-pending" or (i==1 and cut=="first-returned"):break
        other=order[1-i]
        m.grant(h)
        m.until(h,lambda s:h not in m.waiting)
        if i==0:
            m.pending_probe(other)
            if cut=="first-read":break
        nxt=(cur+1)&0xffff
        if nxt==limit:nxt=0
        empty=nxt==bound
        expected=0xffffffff if empty else signed_ticket(int.from_bytes(m.cpu.mem_read(TAB+2*cur,2),"little"))
        expected_returns[h]=expected
        m.until(h,lambda s:m.before_release(h))
        if empty:empties+=1
        else:cur=nxt;successes+=1
        if i==0:
            m.pending_probe(other)
            if cut=="before-first-release":break
        need(m.step(h)=="advanced" and h in m.released and h not in m.returns,"Release was conflated with return")
        if i==0 and cut=="second-returns-first":continue
        m.until(h,lambda s:s=="returned")
        if i==0:m.pending_probe(other)
    if cut=="second-returns-first":m.until(order[0],lambda s:s=="returned")
    need(all(expected_returns[h]==val for h,val in m.returns.items()),"Incorrect returned ID")
    actual_order=[e[0] for e in m.events if e[1]=="return"]
    if cut=="second-returns-first":need(actual_order==list(order[::-1]),"Did not observe reversed return chronology")
    cursor=int.from_bytes(m.cpu.mem_read(CUR,2),"little")
    need(bytes(m.cpu.mem_read(STACK,0x10000))==b"\x39"*0x10000,"Leaf touched either hart's stack backing")
    need(cursor==cur and m.u32(GP+0x7f0)==(0xffffffff+successes)&0xffffffff,"Incorrect shared cursor or success count")
    if m.stats:
        need(m.u32(m.stats+0x50)==(0xffffffff+successes)&0xffffffff and
             m.u32(m.stats+0x54)==(0xffffffff+empties)&0xffffffff,"Incorrect shared statistics")
    if observer is not None:observer(m)
    return dict(ordered=digest(json.dumps(m.events,separators=(",",":")).encode()), events=len(m.events), memory=digest(m.snapshot()),
                returns=[[h,m.returns[h]] for h in order if h in m.returns], return_order=actual_order, cursor=cursor, successes=successes, empty=empties,
                pending=sorted(m.waiting), active=m.owner, released=sorted(m.released), pending_probes=len(m.probes),
                status_read_pcs=sorted(set(m.read_pcs.values())))


def run():
    imgs=views()
    need(imgs["parent"][0][0x4c16:0x4ccc]==imgs["child"][0][0x4c16:0x4ccc]==imgs["selected"][0][0x4c16:0x4ccc],"Original pop changed")
    result={}
    for harts,slot in (((0,7),19),((3,7),31)):
        for order in (harts,harts[::-1]):
            for scene in CASES:
                for cut in ("both-pending","first-read","before-first-release","first-returned","second-returns-first","complete"):
                    left=run_case(imgs["parent"][0],ORIGINAL,harts,order,slot,scene,cut)
                    right=run_case(imgs["child"][0],TARGET,harts,order,slot,scene,cut)
                    pcs=[left.pop("status_read_pcs"),right.pop("status_read_pcs")]
                    need(left==right and pcs[0]==[0x84004c44] and len(pcs[1])==1,"Native/linked C contention histories differ")
                    key=f'{harts[0]}-{harts[1]}:grant-{order[0]}-{order[1]}:{scene}:{cut}'
                    result[key]=dict(**left,read_pcs=[p[0] for p in pcs])
    return dict(pair=sha(HERE/"PAIR.json"), cases=result,hardware_grant_observed=False, physical=False, production_selected=False,
                scope="Two RV32 contexts, shared SRAM and actual CPU loads/stores; exclusive completion of the pending read is an explicit external assumption.")


if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--write",action="store_true");a=p.parse_args()
    r=run();s=json.dumps(r,sort_keys=True,indent=2)+"\n";f=HERE/"SHARED_POP.json"
    if a.write:f.write_text(s)
    else:need(f.read_bytes()==s.encode(),"Different shared-pop evidence")
    print(len(r["cases"]),"paired two-hart histories, including stalled prefixes and normal completions")

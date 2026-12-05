"""Positive observations inside the selected binding and its six legitimate public wrappers."""
import struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
import delivery_pair as p
from delivery_pair import BASE,need,get,sha,digest
from return_run import X,PC,transfer
from test_firmware_mailbox_dispatch import MBOX


def base_symbols():
    i=p.cold.parent.i;m=get(i["RAW"]/"manifest.json")
    f=i["RAW"]/(p.ROOT/m["symbol_files"]["base"]).relative_to(i["LOGICAL"]);need(sha(f)==m["components"]["base"]["sha256"],"Different symbol source")
    with f.open("rb") as fp:
        sy=ELFFile(fp).get_section_by_name(".symtab")
        out={}
        for name in ("npu_emulation_bootstrap_mailbox","npu_bootstrap_begin","npu_bootstrap_finish","npu_emulation_bootstrap_state"):
            s,=sy.get_symbol_by_name(name);out[name]=(s["st_value"],s["st_size"])
        return out


class Trace:
    def __init__(self,guest,code,side,add,symbols):
        self.h=guest;self.vm=guest.cpu;self.code=code;self.side=side;self.sy=symbols;self.rows=[];self.row=None;self.wire=b""
        self.timeline=[];self.samples={};self.packets={};self.table={};self.base=base_symbols();self.local=self.base["npu_emulation_bootstrap_state"][0]+20
        self.reg=lambda i:self.vm.reg_read(X[i])&0xffffffff;self.gprs=lambda:[self.reg(i) for i in range(32)]
        def bind(at,fn):add(UC_HOOK_CODE,fn,begin=at,end=at)
        addr,n=self.base["npu_emulation_bootstrap_mailbox"]
        add(UC_HOOK_CODE,self.binding,begin=addr,end=addr+n-1)
        for label in ("npu_bootstrap_begin","npu_bootstrap_finish"):
            def phase(vm,pc,n,_,label=label):
                if self.row is not None:self.event(label,pc,self.reg(1))
            bind(self.base[label][0],phase)
        for label,pc in (("public-irq",0x840030b2),("retail-isr",0x84003cd6),("retail-wifi",0x84003a9c)):
            def irq(vm,pc,n,_,label=label):
                if self.row is not None:self.event(label,pc,self.reg(1))
            bind(pc,irq)
        for k,(api,entry,size,width,call,impl) in p.SPEC.items():
            slot=0x3e900178+4*api
            def token(v,entry=entry):return "wrapper" if v==entry else "zero" if v==0 else "different"
            self.table[k]=dict(initial=token(int.from_bytes(self.vm.mem_read(slot,4),"little")),writes=[])
            def table_write(vm,op,a,n,v,_,k=k,token=token):
                self.table[k]["writes"].append([vm.reg_read(PC),n,token(v)])
            def table_read(vm,op,a,n,v,_,k=k,entry=entry):
                if self.row is not None and self.row["name"]==k:
                    where=vm.reg_read(PC);lo,ln=self.base["npu_emulation_bootstrap_mailbox"]
                    if lo<=where<lo+ln:
                        need(n==4 and int.from_bytes(vm.mem_read(a,n),"little")==entry,"Different selected slot value")
                        self.event("table-read",where,entry)
            add(UC_HOOK_MEM_WRITE,table_write,begin=slot,end=slot+3);add(UC_HOOK_MEM_READ,table_read,begin=slot,end=slot+3)
            for tag,pc in (("wrapper",entry),("implementation",impl),("implementation-link",call+4),("wrapper-ret",entry+size-2)):
                def obs(vm,pc,n,_,tag=tag,k=k):self.wrapper(tag,k,pc,n)
                bind(pc,obs)
        for k in ("w29_read_word","w29_read_byte"):
            def source(vm,pc,n,_,k=k):
                if self.row is None:return
                need(self.side=="child" and self.reg(10)==self.local,"Incorrect C reader argument")
                rt=self.sy["w29_"+self.row["name"]+"_route"];ra=self.reg(1)
                need(ra==rt["pc"]+12 and self.code[ra-4-BASE:ra-BASE]==p.cold.image.jal(ra-4,pc,1),"Missing route-to-C link")
                self.event("C-reader",pc,ra)
            bind(symbols[k]["pc"],source)
        def diag_call(vm,pc,n,_):
            if self.row is not None and self.row["api"]==32:self.event("pre-diagnostic-call",pc,pc+n)
        bind(0x8400fba0,diag_call)
        def diag_link(vm,pc,n,_):
            if self.row is not None and self.row["api"]==32:self.event("pre-diagnostic-link",pc,self.reg(1))
        bind(0x8400fba4,diag_link)
        def reply_store(vm,op,a,n,val,_):
            if self.row is None:return
            pc=vm.reg_read(PC);need(n==4 and val==7 and "binding-link" in self.row["cuts"],"No prior handled wrapper return")
            self.event("reply-store",pc,n,val);self.timeline.append(["guest-reply",self.row["api"],pc])
        add(UC_HOOK_MEM_WRITE,reply_store,begin=MBOX+0x3c,end=MBOX+0x3f)
        add(UC_HOOK_MEM_READ,self.payload,begin=self.local,end=self.local+11)
        self.slot=0x3e90469c;add(UC_HOOK_MEM_WRITE,self.publish,begin=self.slot,end=self.slot+3)
        add(UC_HOOK_MEM_READ,self.recheck,begin=self.slot,end=self.slot+3)
        def delay(vm,pc,n,_):
            if self.reg(1)==0x84004f16:self.timeline.append(["wait",pc,self.reg(10)])
        bind(p.prev.w26.DELAY,delay)

    def event(self,name,*values):self.row["events"].append([name,*values])

    def begin(self,wire,serial):
        words=struct.unpack("<3I",wire);api=words[1];key=p.NAMES[api]
        need(self.row is None and api==p.ORDER[len(self.rows)],"Non-nominal or repeated delivery")
        self.wire=wire;self.packets[key]={"provider":wire.hex()};self.row=dict(api=api,name=key,serial=serial,bytes=len(wire),request=digest(wire),events=[],cuts={},loads=[])
        self.timeline.append(["submit",api,serial])

    def binding(self,vm,pc,n,_):
        r=self.row
        if r is None:return
        _,target,_,_,_,_=p.SPEC[r["name"]];word=int.from_bytes(self.code[pc-BASE:pc-BASE+n],"little")
        if pc==self.base["npu_emulation_bootstrap_mailbox"][0]:self.event("binding",pc,self.reg(1))
        tr=transfer(pc,word,n,self.reg)
        if tr and tr.rd==1 and tr.target==target:
            need("dispatch" not in r,"Repeated native wrapper selection")
            r["dispatch"]=dict(pc=pc,word=word,size=n,target=target,link=tr.fallthrough,sp=self.reg(2))
            self.event("dispatch",pc,tr.fallthrough)
        if "dispatch" in r and pc==r["dispatch"]["link"]:
            need(r.get("ret_target")==pc and self.reg(1)==pc and self.reg(10)==1 and self.reg(2)==r["dispatch"]["sp"],"Wrapper did not return handled to the real binding")
            self.cut("binding-link");self.event("binding-link",pc,self.reg(1),self.reg(10))

    def cut(self,name):
        g=self.gprs();r=self.row
        need(name not in r["cuts"],"Duplicate register observation")
        r["cuts"][name]=dict(gpr=digest(struct.pack("<32I",*g)),ra=g[1],sp=g[2]);self.samples.setdefault(r["name"],{})[name]=g

    def wrapper(self,tag,key,pc,n):
        r=self.row
        if r is None:return
        # An implementation may be used elsewhere, but never count an unrelated visit as this public invocation.
        if r["name"]!=key:return
        api,entry,size,width,call,impl=p.SPEC[key]
        if tag=="wrapper":
            need(r.get("dispatch",{}).get("link")==self.reg(1) and self.reg(10)==self.local,"Wrong checked dispatcher/public argument")
            data=bytes(self.vm.mem_read(self.local,12));need(data==self.wire,"Not the actual validated snapshot")
            self.packets[key]["local"]=data.hex();r["snapshot"]=digest(data);self.cut("wrapper")
        elif tag=="implementation":
            want=int.from_bytes(self.wire[8:8+width],"little")
            need(self.reg(10)==want and self.reg(1)==call+4 and len(r["loads"])==1,"Incorrect implementation argument/link")
            self.cut("implementation")
        elif tag=="implementation-link":
            need("implementation" in r["cuts"] and self.reg(1)==pc,"Lost the original implementation return link");self.cut("implementation-link")
        else:
            raw=int.from_bytes(self.code[pc-BASE:pc-BASE+n],"little");tr=transfer(pc,raw,n,self.reg)
            need(tr and tr.ret and tr.target==r["dispatch"]["link"] and self.reg(10)==1 and self.reg(2)==r["dispatch"]["sp"],"Not a real handled return")
            r["ret_target"]=tr.target;self.cut("wrapper-ret")
        self.event(tag,pc,self.reg(1))

    def payload(self,vm,op,a,n,v,_):
        r=self.row
        if r is None or "wrapper" not in r["cuts"] or "implementation" in r["cuts"]:return
        _,entry,_,width,_,_=p.SPEC[r["name"]];pc=vm.reg_read(PC)
        need(a==self.local+8 and n==width and not r["loads"],"Incorrect or repeated snapshot access")
        want=0x8400fba4 if r["api"]==32 else entry
        if self.side=="child":want=self.sy["w29_read_word" if n==4 else "w29_read_byte"]["pc"]
        need(pc==want and bytes(vm.mem_read(a,n))==self.wire[8:8+n],"Not the actual selected load")
        r["loads"].append(dict(pc=pc,offset=8,width=n,value_sha256=digest(self.wire[8:8+n])))
        self.event("value-read",pc,n)

    def publish(self,vm,op,a,n,val,_):
        pc=vm.reg_read(PC);token=digest(struct.pack("<I",val&0xffffffff)) if val else "zero"
        need(a==self.slot and n==4,"Partial resident pointer change")
        self.timeline.append(["store",pc,token])
        if self.row is not None:
            need(self.row["api"]==32 and pc==0x8400e320 and "implementation" in self.row["cuts"],"Unrelated in-flight publication")
            self.event("resident-store",pc,token)

    def recheck(self,vm,op,a,n,val,_):
        pc=vm.reg_read(PC)
        if pc not in (0x84004f0a,0x84004f16):return
        token=int.from_bytes(vm.mem_read(a,n),"little");self.timeline.append(["builder-read",pc,digest(struct.pack("<I",token)) if token else "zero"])

    def finish(self,flags,reply):
        r=self.row;need(r is not None and flags==7 and self.wire==reply and "binding-link" in r["cuts"],"Incomplete checked guest return")
        need(bytes(self.vm.mem_read(self.local,12))==self.wire,"The six SET wrappers must not change the validated snapshot")
        names=[e[0] for e in r["events"]]
        for name in ("binding","dispatch","wrapper","implementation","implementation-link","wrapper-ret","binding-link","value-read"):
            need(names.count(name)==1,"Incomplete/duplicate "+name)
        need(names.count("C-reader")==(self.side=="child") and names.count("resident-store")==int(r["api"]==32),"Incorrect side-specific visits")
        r.update(reply=digest(reply),flags=flags);self.timeline.append(["reply",r["api"],r["serial"]]);self.rows.append(r);self.row=None

    def guest_reply(self,result):
        r=self.row;need(r is not None and result["flags"]==7 and result["callbacks"]==[hex(p.SPEC[r["name"]][1])],"Wrong mailbox response")
        data=struct.pack("<3I",*result["words"]);need(data==self.wire,"Reply differs from its nominal SET request")
        self.packets[r["name"]]["reply"]=data.hex();self.timeline.append(["mailbox-return",r["api"],result["flags"]]);self.event("mailbox-return",result["flags"])

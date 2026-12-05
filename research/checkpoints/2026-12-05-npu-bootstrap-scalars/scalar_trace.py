"""Passive scalar and nominal resource-publication observations inside the already checked callback."""
import struct
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
import scalar_pair as p
from scalar_pair import need,digest
from return_run import X,PC

FIELD=0x3e902a78
EXTENTS={"txcheck":34,"pkt":80,"txpkt":82,"ba":80}
def token(v,n):return digest(int(v).to_bytes(n,"little"))
def packed(g):return digest(struct.pack("<32I",*g))
class Trace:
    def __init__(self,h,code,side,obs,add,symbols):
        self.h=h;self.vm=h.cpu;self.side=side;self.obs=obs;self.symbols=symbols;self.gprs={};self.active=None
        self.flag=[];self.resource={k:[] for k in EXTENTS};self.diag={k:[] for k in ("band0","force")};self.route=[];self.order=[]
        starts={v[0]:k for k,v in p.SITES.items()};ends={v[0]+4:k for k,v in p.SITES.items()}
        def hook(at,cb):add(UC_HOOK_CODE,cb,begin=at,end=at)
        def point(vm,pc,n,_):
            name=self.name()
            if name not in ("force","band0"):return
            if pc in ends:
                k=ends[pc];need(self.active==k and "after" not in self.gprs[k],"Out-of-order native scalar rejoin")
                self.gprs[k]["after"]=self.vec();self.active=None;self.order.append("after:"+k)
            if pc in starts:
                k=starts[pc];need(k not in self.gprs and self.active is None and (name=="band0")==(k=="band"),"Duplicate/wrong scalar start")
                self.gprs[k]={"before":self.vec()};self.active=k;self.order.append("before:"+k)
        for pc in sorted(set(starts)|set(ends)):hook(pc,point)
        for name in p.LEAVES:
            def leaf(vm,pc,n,_,name=name):
                k=self.active;need(self.side=="child" and k in p.SITES and p.SITES[k][1]==name,"Unexpected C path")
                rt=symbols["w30_"+k+"_route"];need(self.reg(1)==rt["pc"]+20,"Wrong C caller");self.route.append([k,name,pc,self.reg(1)])
            hook(symbols["w30_"+name]["pc"],leaf)
        def flag(vm,op,a,n,val,_,write):
            if self.name()!="force":return
            need(self.active in ("store","first","second","third") and n==1 and a==FIELD and write==(self.active=="store"),"Unexpected CPU scalar access")
            value=val&255 if write else vm.mem_read(a,1)[0];before=vm.mem_read(a,1)[0];need(value==0,"Not the nominal captured scalar")
            row=dict(site=self.active,op="write" if write else "read",width=n,value=value,prior=before,pc=vm.reg_read(PC));self.flag.append(row);self.order.append(row["op"]+":"+self.active)
        add(UC_HOOK_MEM_READ,lambda *args:flag(*args,False),begin=FIELD,end=FIELD)
        add(UC_HOOK_MEM_WRITE,lambda *args:flag(*args,True),begin=FIELD,end=FIELD)
        def resource(vm,op,a,n,val,_):
            k=self.name()
            if k not in EXTENTS:return
            pc=vm.reg_read(PC);lo=p.prev.SPEC[k][-1]
            if not lo<=pc<lo+EXTENTS[k]:return
            need(n==4 and "implementation" in self.obs.row["cuts"] and "implementation-link" not in self.obs.row["cuts"],"Field write outside its nominal invocation")
            used=self.resource[k];need(not used,"Repeated nominal field publication")
            used.append(dict(pc=pc,width=n,input=self.obs.row["loads"][0]["value_sha256"],stored=token(val&0xffffffff,4),
                             prior=digest(bytes(vm.mem_read(a,4))),in_implementation=True))
        add(UC_HOOK_MEM_WRITE,resource,begin=0x3e900000,end=0x3e90647f)
        def notice(vm,pc,n,_):
            k=self.name()
            if k not in ("force","band0"):return
            if "implementation" not in self.obs.row["cuts"] or "implementation-link" in self.obs.row["cuts"]:return
            msg=self.cstr(self.reg(10));arg=self.cstr(self.reg(11))
            if k=="band0":need(msg=="%s L%d not support on eagle\n" and arg=="wifi_mail_set_wait_npu_band0_on_cpu_wrapper" and self.reg(12)==0x232b,"Different unsupported notice")
            else:need(msg=="isForceToCpu=%s\n" and arg=="false","Unexpected nominal flag notice")
            tail=k=="band0";link=self.reg(1) if tail else pc+4
            need(code[pc-p.BASE:pc-p.BASE+4]==p.cold.image.jal(pc,p.prev.DIAG,0 if tail else 1),"Not the native diagnostic transfer")
            self.diag[k].append(dict(pc=pc,link=link,format=msg,argument=arg,line=self.reg(12) if tail else None,tail=tail,backend="modeled-logger"))
            self.order.append("diagnostic:"+k)
        for pc in (0x8400dcd6,0x8400db06):hook(pc,notice)
        def sink(vm,pc,n,_):
            k=self.name()
            if k in self.diag and self.diag[k] and "sink" not in self.diag[k][0]:
                d=self.diag[k][0];need(self.reg(1)==d["link"],"Different modeled log return link");d["sink"]=pc
        hook(p.prev.DIAG,sink)
        def resumed(vm,pc,n,_):
            k=self.name()
            if k in self.diag and self.diag[k]:
                d=self.diag[k][0];need(d.get("sink")==p.prev.DIAG and d["link"]==pc,"Missing modeled logger arrival or return");d["resumed"]=pc
        for pc in (p.prev.SPEC["band0"][4]+4,0x8400db0a):hook(pc,resumed)
    def reg(self,i):return self.vm.reg_read(X[i])&0xffffffff
    def vec(self):return [self.reg(i) for i in range(32)]
    def name(self):return self.obs.row["name"] if self.obs.row is not None else None
    def cstr(self,at):
        need(p.BASE<=at<p.BASE+0x58000,"Not an original diagnostic literal")
        return bytes(self.vm.mem_read(at,96)).split(b"\0",1)[0].decode("ascii")
    def result(self):
        need(self.active is None and set(self.gprs)==set(p.SITES) and all(set(g)=={"before","after"} for g in self.gprs.values()),"Missing scalar cuts")
        need(self.gprs["second"]["after"]==self.gprs["third"]["before"],"Adjacent volatile reads did not share a boundary")
        for k,pair in self.gprs.items():
            before=pair["before"];expect=before.copy()
            if k=="band":expect[12]=0x232b
            elif k!="store":expect[15]=0
            need(pair["after"]==expect,"Unexpected register effect at "+k)
        need([(v["site"],v["op"],v["value"]) for v in self.flag]==[("store","write",0),("first","read",0),("second","read",0),("third","read",0)],"Missing real distinct volatile accesses")
        for v in self.flag:
            k=v["site"];pc=p.SITES[k][0] if self.side=="parent" else self.symbols["w30_"+p.SITES[k][1]]["pc"]+4
            need(v["pc"]==pc,"Wrong CPU load/store instruction")
        need(len(self.route)==(0 if self.side=="parent" else 5) and all(len(v)==1 for v in self.resource.values()),"Missing observed calls or nominal publications")
        need(len(self.diag["band0"])==len(self.diag["force"])==1 and self.diag["band0"][0]["resumed"]==p.prev.SPEC["band0"][4]+4 and self.diag["force"][0]["resumed"]==0x8400db0a,"Wrong actual diagnostic return")
        return dict(sites={k:{when:dict(gpr=packed(g),ra=g[1],sp=g[2]) for when,g in pair.items()} for k,pair in self.gprs.items()},
                    flag=self.flag,resources=self.resource,diagnostics=self.diag,routes=self.route,order=self.order)

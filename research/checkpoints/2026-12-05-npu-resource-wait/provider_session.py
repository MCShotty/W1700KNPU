"""A passive continuation of the same genuine PCI provider, bounded at its public return to mt76."""
import struct
from unicorn import UC_HOOK_CODE
import wait_pair as p
from wait_pair import need,digest
import pci_prefix as pci
import provider_run as old

OPS=("DISCOVER","BIND","STOP","STATUS")
PLANS={"together":((0,1,2,3,4,5,6,7),),"staggered":((0,),(1,2,3),(4,5,6,7))}

class Bus(old.SixOnly):
    def __init__(self,h,binding,trace,request,monitor,plan,identity,adm):
        super().__init__(h,binding,trace,request);self.watch=monitor;self.plan=PLANS[plan];self.identity=identity;self.adm=adm;self.audit=None;self.owner=None
        self.controls=[];self.ticks=[];self.inner=False;self.cuts=[];self.session_return=None;self.all_harts=[]
    def wire(self,serial,wire):
        m=self.watch;prior=m.phase
        if len(wire)==12:
            need(1<=serial-1<=6 and len(self.controls)==1,"Unexpected regular SET window");op=struct.unpack_from("<I",wire,4)[0];m.phase="set:"+str(op)
            self.cuts.append(dict(side="enter",op=op,order=m.next()))
            r=super().wire(serial,wire);self.cuts.append(dict(side="reply",op=op,order=m.next()));m.phase=prior;return r
        need(len(wire)==80 and self.audit is not None and self.audit.pending is not None,"Not an issued native control exchange")
        words=struct.unpack("<20I",wire);op=words[5];idx=len(self.controls)
        need(op==(idx if idx<3 else 3) and self.audit.pending["operation"]==OPS[op] and (idx==0 or self.inner and len(self.frames)==6),"Unexpected normal control order")
        if idx>=3:need(len(self.ticks)==idx-2,"STATUS did not follow a real provider sleep")
        m.phase="control:"+OPS[op];before=m.snap();order=m.next()
        if op==0:flags,reply=super().wire(serial,wire)
        else:flags,reply=self.peer_type.wire(self,serial,wire)
        rs=struct.unpack("<20I",reply);nonce=tuple(words[7:9]);need(any(nonce),"No actual provider session owner")
        if self.owner is None:self.owner=nonce
        returned_boot=rs[17]|(rs[18]<<32);submitted_boot=words[17]|(words[18]<<32)
        need(nonce==self.owner==tuple(rs[7:9]) and returned_boot==self.identity and (submitted_boot==0 if op==0 else submitted_boot==self.identity),"Different owner or loader generation")
        need(flags==7 and rs[5]==op and rs[9]==0 and rs[16]==words[16] and words[16]==idx+1 and rs[11]==m.snap()["mask"],"Unaccepted or mismatched genuine control reply")
        rec=dict(operation=OPS[op],serial=serial,sequence=words[16],rx_sequence=rs[16],request=digest(wire),reply=digest(reply),status=rs[9],flags=flags,
                 owner_matches_discovery=True,request_boot="discovery" if op==0 else "loader-identity",reply_boot="loader-identity",epoch=rs[6],
                 parked=rs[11],ready=rs[12],drain=rs[13],released=rs[14],armed=rs[15],before=before,after=m.snap(),entered=order,completed=m.next())
        need(not any(rec[k] for k in ("ready","drain","released","armed")),"A device-qualified result would exceed this experiment")
        self.controls.append(rec);m.phase=prior;return flags,reply
    def tick(self,n):
        need(n==len(self.ticks)+1<=len(self.plan) and self.inner and len(self.controls)>=3 and self.controls[-1]["operation"] in ("STOP","STATUS"),"Unexpected native sleep")
        h=self.h;m=self.watch;pre=m.snap();group=self.plan[n-1];out=[]
        need(bool(getattr(h,"raw_cold_ring_gate",None)),"This run requires the loader-selected closed gate")
        for hart in group:
            need(hart not in self.all_harts,"Duplicate hart schedule");self.all_harts.append(hart);m.phase=f"sleep:{n}:hart:{hart}";before=m.snap()
            if hart==0:
                need(n==1 and h.hart==0,"Coordinator scheduled twice");self.coordinator.finish()
            else:h.worker(hart)
            after=m.snap();need(before["epoch"]==after["epoch"] and after["mask"]==before["mask"]|(1<<hart) and h.get32(self.adm+4)==0,"Hart did not execute its own closed park")
            out.append(dict(hart=hart,before=before["mask"],after=after["mask"],terminal=h.cpu.reg_read(old.obs.PC)))
        h.on_core0();m.phase="after-sleep";self.ticks.append(dict(sleep=n,group=list(group),before=pre,after=m.snap(),harts=out,admission=h.get32(self.adm+4),order=m.next()))

class Audit:
    def __init__(self,host,peer,parts,pa):
        self.host=host;self.peer=peer;self.pa=pa;self.parts=parts;peer.audit=self
        self.pending=None;self.session=None;self.ret=None;self.completed=[];self.cpu=host.u
        u=host.u;A=pa.l.A;sp=pa.l.SP;exchange="npu_linux_control_exchange"
        ex,n=host.sym[exchange][:2];self.exchange=dict(pc=ex,bytes=n,sha256=digest(bytes(u.mem_read(ex,n))))
        def hook(pc,fn):u.hook_add(UC_HOOK_CODE,fn,begin=pc,end=pc)
        def begin(vm,pc,n,_):
            need(self.session is None and vm.reg_read(A[0])==pa.P,"Unexpected public session entry")
            self.session=dict(link=vm.reg_read(A[30]),sp=vm.reg_read(sp),locks=tuple(host.lock))
            hook(self.session["link"],returned)
        def returned(vm,pc,n,_):
            if self.ret is None:return
            need(pc==self.session["link"] and vm.reg_read(sp)==self.session["sp"] and vm.reg_read(A[30])==pc and pa.hc.s32(vm.reg_read(A[0]))==0 and
                 tuple(host.lock)==self.session["locks"] and not self.pending and len(self.completed)==len(peer.controls) and peer.watch.snap()["mask"]==255,"Unbalanced public return")
            peer.session_return=dict(entry=parts[pci.SESSION]["pc"],ret=self.ret,caller_resume=pc,caller=pci.CORE,result=0,sp_restored=True,outer_locks_restored=True,
                                     endpoint_entered=False,primary_returned=False,completed_controls=self.completed,exchange=self.exchange)
            host.reached=True;host.retargs=[];vm.emu_stop()
        def session_op(vm,pc,n,_):
            if self.session is None or vm.reg_read(A[30])!=self.session["link"]:return
            if int.from_bytes(vm.mem_read(pc,4),"little")==0xd65f03c0:
                need(vm.reg_read(sp)==self.session["sp"] and pa.hc.s32(vm.reg_read(A[0]))==0,"Different provider return")
                self.ret=pc
        hook(parts[pci.SESSION]["pc"],begin)
        s=parts[pci.SESSION];u.hook_add(UC_HOOK_CODE,session_op,begin=s["pc"],end=s["pc"]+s["bytes"]-1)
        installed=set()
        def call(vm,pc,n,_):
            op=vm.reg_read(A[1]);link=vm.reg_read(A[30]);need(0<=op<len(OPS) and self.pending is None and self.session is not None and s["pc"]<=link-4<s["pc"]+s["bytes"],"Different control caller")
            ins=int.from_bytes(vm.mem_read(link-4,4),"little");dest=link-4+((((ins&0x3ffffff)^0x2000000)-0x2000000)<<2)
            need(ins>>26==0x25 and dest==ex,"Not the native provider's control BL")
            self.pending=dict(operation=OPS[op],call_pc=link-4,word=ins,entry=pc,link=link,sp=vm.reg_read(sp))
            if link not in installed:installed.add(link);hook(link,exchange_return)
        def exchange_return(vm,pc,n,_):
            z=self.pending
            if z is None or z["link"]!=pc:return
            need(vm.reg_read(sp)==z["sp"] and pa.hc.s32(vm.reg_read(A[0]))==0 and len(peer.controls)==len(self.completed)+1 and peer.controls[-1]["operation"]==z["operation"],"Unmatched control completion")
            self.completed.append(dict(operation=z["operation"],call_pc=z["call_pc"],word=z["word"],entry=z["entry"],link=pc,sp_restored=True,result=0));self.pending=None
        hook(ex,call)
    def resume(self,vm,pc):
        need(not self.peer.inner and len(self.peer.frames)==6 and self.pending is None,"Wrong inner initialization return")
        self.peer.inner=True

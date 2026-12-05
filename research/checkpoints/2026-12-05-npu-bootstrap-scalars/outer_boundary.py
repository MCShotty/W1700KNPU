"""Read the actual provider dispatch operand and the success fallthrough; stop BEFORE the next control call."""
import argparse
import json
from pathlib import Path
from unittest.mock import patch
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
import scalar_pair as p
from scalar_pair import HERE,W29,ROOT,sha,digest,get,need
import joint_scalars as j
import pci_prefix as pci

MARK="W30_OUTER_BOUNDARY "
SCOPE="normal-real-PCI/success-fallthrough/stop-before-next-control-call"

def inner():
    reports=[];record=get(HERE/"PCI.json");expected=record["cohorts"]["parent"];real=pci.execute
    loc,=[r for r in expected["calls"] if r["to"]==pci.SESSION];pc=loc["call_pc"];resume=expected["inner_return"]["link"]
    class Audit:
        def __init__(self,host,peer,parts,pa):
            self.host=host;self.peer=peer;self.record=dict(slot_initial=None,slot_reads=[],slot_writes=[],indirect=[],success_prefix=[],next_call=None)
            reports.append(self.record);self.armed=False;self.pa=pa;u=host.u;A=pa.l.A
            # This single, pre-initialized software operation slot is not the registration of a new endpoint.
            slot=pa.P+600;session=parts[pci.SESSION]["pc"];obj=lambda v:"provider-session" if v==session else "different"
            self.record["slot_initial"]=obj(int.from_bytes(u.mem_read(slot,8),"little"));need(self.record["slot_initial"]=="provider-session","Wrong fixture operation")
            def read(vm,op,a,n,v,_):
                self.record["slot_reads"].append(dict(pc=vm.reg_read(pa.l.PC),width=n,object=obj(int.from_bytes(vm.mem_read(a,n),"little"))))
            def write(vm,op,a,n,v,_):self.record["slot_writes"].append(dict(pc=vm.reg_read(pa.l.PC),width=n))
            u.hook_add(UC_HOOK_MEM_READ,read,begin=slot,end=slot+7);u.hook_add(UC_HOOK_MEM_WRITE,write,begin=slot,end=slot+7)
            def indirect(vm,ip,n,_):
                ins=int.from_bytes(vm.mem_read(ip,4),"little");rn=(ins>>5)&31
                need(ins==loc["word"] and ins&0xfffffc1f==0xd63f0000 and rn<30 and vm.reg_read(A[rn])==session and vm.reg_read(A[0])==pa.P,"Not the actual pre-BLR register/receiver")
                self.record["indirect"].append(dict(pc=ip,word=ins,register=rn,target=session,receiver="published-provider",link=ip+n))
            u.hook_add(UC_HOOK_CODE,indirect,begin=pc,end=pc)
            target=host.sym["npu_linux_control_exchange"][0]
            def after(vm,ip,n,_):
                if not self.armed:return
                ins=int.from_bytes(vm.mem_read(ip,4),"little")
                if ins>>26==0x25:
                    dst=ip+((((ins&0x3ffffff)^0x2000000)-0x2000000)<<2)
                    need(dst==target and vm.reg_read(A[1])==1 and vm.reg_read(A[22])==0 and len(peer.frames)==6 and len(peer.discovery)==1,"Unexpected next call")
                    self.record["next_call"]=dict(pc=ip,word=ins,target=dst,symbol="npu_linux_control_exchange",operation="BIND",entered=False,returned=False)
                    host.reached=True;host.retargs=[];vm.emu_stop();return
                self.record["success_prefix"].append([ip,ins])
            u.hook_add(UC_HOOK_CODE,after,begin=resume+4,end=resume+24)
            def no_exchange(vm,ip,n,_):
                need(not self.armed,"Executed another transaction after the verified initialization return")
            u.hook_add(UC_HOOK_CODE,no_exchange,begin=target,end=target)
        def resume(self,vm,ip):
            need(not self.armed and ip==resume and vm.reg_read(self.pa.l.A[0])==0 and len(self.peer.frames)==6,"Not the real success return")
            self.armed=True;self.record["success_prefix"].append([ip,int.from_bytes(vm.mem_read(ip,4),"little")])
    with patch.object(pci,"execute",lambda *args:real(*args,extra=Audit)):fresh=j.inner()
    need(fresh["host"]==record["cohorts"] and fresh["effects"]==get(HERE/"EFFECTS.json")["cohorts"],"Additional passive observation changed original history")
    need(digest(json.dumps(fresh["samples"],sort_keys=True,separators=(",",":")).encode())==get(HERE/"EFFECTS.json")["register_capture"],"New observers changed the registers")
    need(len(reports)==2 and reports[0]==reports[1],"Partial/different post-return record")
    for r in reports:
        need(len(r["indirect"])==1 and not r["slot_writes"] and r["slot_reads"]==[dict(pc=pc-8,width=8,object="provider-session")],"Not a single preinstalled slot read")
        need(r["success_prefix"]==[[resume,0x2a0003f6],[resume+4,0x35fff980],[resume+8,0xaa1703e0],[resume+12,0x52800021]] and r["next_call"]["pc"]==resume+16,"Different actual success branch")
    return dict(schema="w30-outer-boundary/v1",scope=SCOPE,pci=sha(HERE/"PCI.json"),effects=sha(HERE/"EFFECTS.json"),producer=sha(ROOT/"firmware/source-lock.json"),
                cohorts=dict(zip(("parent","child"),reports,strict=True)),additional_requests=0,primary_returned=False,physical=False)

if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--inner",action="store_true");ap.add_argument("--write",action="store_true");ap.add_argument("--root",type=Path,default=ROOT);a=ap.parse_args()
    need(a.root.resolve()==ROOT,"Wrong checkout")
    if a.inner:print(MARK+json.dumps(inner(),sort_keys=True),flush=True)
    else:
        leg=j.old.base.cold.old_boot.prev.prior;ancestor=leg.w22.parent_boot;rt=ancestor.co.project_runtime(ROOT)
        paths=(HERE,W29,p.prev.W28,p.prev.prev.W27,p.prev.prev.W26,p.prev.prev.w26.W25,p.prev.prev.w26.prev.W24,p.prev.prev.w26.prev.outer.W23,leg.W22,leg.w22.PARENT,ancestor.LEAVES,ancestor.COLD,ancestor.OBSERVER)
        r=rt.sandbox_run(ROOT,Path(__file__),label="scalar-limit",marker=MARK,schema="w30-outer-boundary/v1",scope=SCOPE,extra_paths=tuple(v.relative_to(ROOT) for v in paths))
        f=HERE/"OUTER_BOUNDARY.json";s=json.dumps(r,sort_keys=True,indent=2)+"\n"
        if a.write:f.write_text(s)
        else:need(f.read_text()==s,"Different public caller boundary")
        print("Verified actual native indirect-call operand and four success instructions; next call was not executed")

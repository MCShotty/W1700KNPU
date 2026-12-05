"""Observe what the real AArch64 caller does after the fixed bus returns; do not supply register or memory values."""
import argparse
import json
from pathlib import Path
from unittest.mock import patch
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_READ
import provider_run as run
from delivery_pair import HERE,ROOT,W28,CACHE,sha,get,need,digest
import delivery_pair as p

MARK="W29_HOST_COMPLETION "
SCOPE="six-successful-provider-calls/host-side-receipt-observation"

def inner():
    cp,pa=run.backend();original=pa.Probe;roles=[]
    class Observer(original):
        def __init__(self,*args):
            super().__init__(*args);u=self.u;A=pa.l.A;cmd="airoha_npu_wlan_cmd_with_retry";mem="airoha_npu_wlan_init_memory"
            start,n=self.sym[cmd];lo,ln=self.sym[mem];self.active=None;self.done=[];roles.append(self.done)
            def enter(vm,pc,size,_):
                need(self.active is None and len(self.done)<6,"Unexpected command entry")
                link=vm.reg_read(A[30]);need(lo<=link-4<link<=lo+ln,"Not a command called by init_memory")
                self.active=dict(api=p.ORDER[len(self.done)],entry=pc,link=link,sp=vm.reg_read(pa.l.SP),phase="submitted",events=[],
                                 post_reply_flag_reads=[],post_reply_source_reads=[],real_return=[],delay_entries=0)
            u.hook_add(UC_HOOK_CODE,enter,begin=start,end=start)
            def ret(vm,pc,size,_):
                x=self.active
                if x is None:return
                ins=int.from_bytes(vm.mem_read(pc,4),"little")
                if ins&0xfffffc1f==0xd65f0000 and vm.reg_read(A[(ins>>5)&31])==x["link"]:
                    need(x["phase"]=="replied" and not x["real_return"],"Unpaired command RET")
                    x["real_return"]=[pc,vm.reg_read(A[30]),vm.reg_read(pa.l.SP),pa.hc.s32(vm.reg_read(A[0]))];x["events"].append("command-ret")
            u.hook_add(UC_HOOK_CODE,ret,begin=start,end=start+n-1)
            def resume(vm,pc,size,_):
                x=self.active
                if x is None or pc!=x["link"]:return
                need(len(x["real_return"])==4 and x["real_return"][1:]==[pc,x["sp"],0] and vm.reg_read(pa.l.SP)==x["sp"] and pa.hc.s32(vm.reg_read(A[0]))==0,"Incorrect command return/status")
                x["events"].append("caller-resume");x["resume"]=pc;self.done.append(x);self.active=None
            u.hook_add(UC_HOOK_CODE,resume,begin=lo,end=lo+ln-1)
            def read(vm,op,a,n,value,_):
                x=self.active
                if x is not None and x["phase"]=="replied":
                    x["post_reply_source_reads"].append([vm.reg_read(pa.l.PC),a-pa.BUF,n])
            u.hook_add(UC_HOOK_MEM_READ,read,begin=pa.BUF,end=pa.BUF+11)
        def external(self,name,args):
            if self.active is not None and name=="__const_udelay":self.active["delay_entries"]+=1
            return super().external(name,args)
        def reg(self,op,reg,x):
            before=self.active;rc=super().reg(op,reg,x)
            if before is not None and reg==pa.hc.SERIAL and op!="regmap_read":
                need(before["phase"]=="submitted" and self.wires[-1]["op"]==before["api"] and self.wires[-1]["bytes"]==12,"Unexpected serialized command")
                before["phase"]="replied";before["events"].append("bus-return");before["bus_reply"]=digest(bytes(self.u.mem_read(pa.BUF,12)))
            elif before is not None and before["phase"]=="replied" and op=="regmap_read" and reg==pa.hc.FLAGS:
                value=int.from_bytes(self.u.mem_read(x,4),"little");before["post_reply_flag_reads"].append(value);before["events"].append("regmap-status")
            return rc
    with patch.object(pa,"Probe",Observer):joined=run.inner()
    expected=get(HERE/"DELIVERY.json");raw=joined.pop("samples");pk=joined.pop("packets")
    for label,data in (("register_capture",raw),("packet_capture",pk)):joined[label]=digest(json.dumps(data,sort_keys=True,separators=(",",":")).encode())
    need(joined==expected,"Adding the passive host observer changed the underlying joined run")
    need(len(roles)==2 and roles[0]==roles[1] and len(roles[0])==6,"Incomplete host A/B comparison");out={}
    for side,rows in zip(("parent","child"),roles,strict=True):
        host=joined["cohorts"][side]["host"]
        need(sum(x["delay_entries"] for x in rows)==host["software_delays"],"Unattributed delay")
        for x,f,entry in zip(rows,host["frames"],host["entries"][2:],strict=True):
            need(x["api"]==f["api"] and x["bus_reply"]==f["reply"] and [x["entry"],x["link"],x["sp"]]==entry[1:],"Unmatched provider/guest pair")
        out[side]=rows
    return dict(schema="w29-host-completion/v1",scope=SCOPE,delivery=sha(HERE/"DELIVERY.json"),provider=sha(HERE/"PROVIDER.json"),cohorts=out,
                includes_modeled_kernel_memcpy=False,buffer_read_scope="CPU instructions in the 12-byte shared source after bus return until command caller resumes",
                new_messages=False,physical=False)

if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--inner",action="store_true");ap.add_argument("--write",action="store_true");ap.add_argument("--root",type=Path,default=ROOT);a=ap.parse_args()
    need(a.root.resolve()==ROOT,"Wrong checkout")
    if a.inner:print(MARK+json.dumps(inner(),sort_keys=True),flush=True)
    else:
        legacy=run.base.cold.old_boot.prev.prior;old=legacy.w22.parent_boot;rt=old.co.project_runtime(ROOT)
        paths=(HERE,W28,p.prev.W27,p.prev.W26,p.prev.w26.W25,p.prev.w26.prev.W24,p.prev.w26.prev.outer.W23,legacy.W22,legacy.w22.PARENT,old.LEAVES,old.COLD,old.OBSERVER)
        r=rt.sandbox_run(ROOT,Path(__file__),label="delivery-host",marker=MARK,schema="w29-host-completion/v1",scope=SCOPE,extra_paths=tuple(v.relative_to(ROOT) for v in paths))
        out=HERE/"HOST_COMPLETION.json";s=json.dumps(r,sort_keys=True,indent=2)+"\n"
        if a.write:out.write_text(s)
        else:need(out.read_text()==s,"Different host command observations")
        print("Observed six native Linux command returns per image")

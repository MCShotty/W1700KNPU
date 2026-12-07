"""Run the original paired PCI host and the same checked guest all the way to the public provider return."""
import argparse
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import wait_pair as p
from wait_pair import HERE,W30,W29,ROOT,CACHE,get,sha,digest,need
import joint_scalars as before
import provider_run as old
import pci_prefix as pci
import scalar_trace as scalars
from consumers import Observations
from coordinator import Coordinator
from provider_session import Bus,Audit,PLANS

def norm(v):return digest(json.dumps(v,sort_keys=True,separators=(",",":")).encode())

def inner(plan,observe_guest=None):
    leg=old.base.cold.old_boot.prev.prior.w22.parent_boot;rt=leg.co.project_runtime(ROOT);stage=rt.stage_boot_module(ROOT);stage.check_sandbox(ROOT,HERE)
    import reader_boot as rb
    from test_bootstrap_v2_composition import STATE,native
    imp=leg.co.scoped(rb,ROOT,stage.INGRESS,"ingress_inputs");parent=imp.parent;test=leg.co.scoped(rb,ROOT,stage.DELIVERY,"boot_candidate");binding=test.raw.composition
    cp,pa=old.backend();mods=cp.modules(True);need(all(sha(f)==d for f,d,_,_ in mods),"Wrong Linux modules")
    sy=get(W30/"PAIR.json")["build"]["symbols"];wrap=get(W29/"PAIR.json")["build"]["symbols"];ims=p.views();rows={};samples={};private={}
    with TemporaryDirectory(dir="/tmp") as t:
        elfs,hooks,_=cp.c._dma.make(Path(t),mods);parts,ranges=pci.symbols(elfs,mods)
        need(parts==get(W30/"HOST.json")["functions"],"Different current PCI cohort")
        for side in ("parent","child"):
            code,data=ims[side];pool=list(struct.iter_unpack("<II",data[0x6300:0x6330]));identity=struct.unpack_from("<Q",data,0x63a0)[0]
            h,_=rb.observers(ROOT,parent,test,pool[-1][0]);pre=leg.co.initial_copy(h.cpu,parent.image,SimpleNamespace(code=code,data=data))
            with stage.hooks(h.cpu) as add:
                obs=old.obs.Trace(h,code,"child",add,wrap);m=Observations(h,side,add,STATE+20,STATE)
                if observe_guest is not None:observe_guest(h,add,m,code,side)
                h.check_hooks();h.hart=0;h.cpu.context_restore(h.fresh);need(h.reset()==p.DELAY,"Reset did not reach its real delay")
                tr=scalars.Trace(h,code,"child",obs,add,sy);peer=Bus(h,binding,obs,pool[-1][0],m,plan,identity,native.ADM)
                peer.coordinator=Coordinator(h,add,m,old.base.cold.old_boot.prev.prior)
                host=pci.execute(elfs,hooks,mods,parts,ranges,peer,data,cp,pa,extra=Audit)
                need(peer.session_return is not None and peer.all_harts==list(range(8)) and len(peer.ticks)==len(PLANS[plan]),"Did not complete normal session")
                got=tr.result();earlier=get(W30/"EFFECTS.json")["cohorts"]["child"]
                need(all(v==earlier[k] for k,v in got.items()) and norm(obs.rows)==earlier["inherited_callbacks"],"Different preceding six callbacks")
                need(host==get(W30/"PCI.json")["cohorts"]["child"],"The measured W30 PCI prefix changed")
                ref=get(W29/"DELIVERY.json")["cohorts"]["child"]["timeline"]
                if side=="parent":need(obs.timeline==ref,"Different native wait timeline")
                else:need(obs.timeline==[v for v in ref if v[0]!="builder-read"],"Unexpected native reader or changed retained timeline")
                actual=m.result();need([v["mask"] for v in [t["after"] for t in peer.ticks]]==([255] if plan=="together" else [1,15,255]),"Wrong schedule masks")
                terminal={str(i):ctx.reg_read(old.obs.PC) for i,ctx in h.contexts.items()}
                oldterm=get(W30/"BOOT.json")["cohorts"]["child"]["terminal"];need(set(terminal)==set(oldterm) and all(terminal[k]==oldterm[k] for k in terminal if k!="0"),"Different parked workers")
                need(h.get32(native.ADM+4)==0 and len(host["frames"])==6 and peer.controls[-1]["parked"]==255,"Missing closed admitted state")
                private[side]=dict(cells={k:v["events"] for k,v in actual["cells"].items()},pairs=peer.coordinator.paired)
                for key,v in actual["cells"].items():
                    events=v["events"];groups=[]
                    for e in events:
                        same={k:i for k,i in e.items() if k!="order"}
                        if not groups or groups[-1]["event"]!=same:groups.append(dict(event=same,count=0,first=e["order"],last=e["order"]))
                        g=groups[-1];g["count"]+=1;g["last"]=e["order"]
                    v.pop("events");v.update(count=len(events),sequence=norm(events),groups=groups)
                rows[side]=dict(pre=pre,controls=peer.controls,sleeps=peer.ticks,public_return=peer.session_return,resources=actual,rx=peer.coordinator.proof,
                                sets=peer.cuts,set_frames=host["frames"],native_timeline=obs.timeline,prior_host=norm(host),prior_callbacks=norm(obs.rows),
                                terminal=terminal,terminal_mask=m.snap(),admission=h.get32(native.ADM+4),l2_bytes=h.l2_writes*4)
                samples[side]=m.regs
    need(samples["parent"]==samples["child"],"Different complete decision-register snapshots")
    a,b=rows["parent"],rows["child"]
    for k in ("public_return","prior_host","prior_callbacks","set_frames","terminal","terminal_mask","admission","l2_bytes"):
        need(a[k]==b[k],"Parent/child divergence: "+k)
    def drop_orders(v):
        if isinstance(v,list):return [drop_orders(i) for i in v]
        if isinstance(v,dict):return {k:drop_orders(z) for k,z in v.items() if k not in ("entered","completed","order")}
        return v
    for k in ("controls","sleeps","sets"):need(drop_orders(a[k])==drop_orders(b[k]),"Different host or guest sequence: "+k)
    return dict(schema="w31-joined-session/v1",scope="source-issued/same-owner/closed-public-return/"+plan,plan=plan,pair=sha(HERE/"PAIR.json"),previous_pci=sha(W30/"PCI.json"),
                previous_effects=sha(W30/"EFFECTS.json"),cohorts=rows,samples=samples,private=private,observer_state_writes=False,physical=False)

def main(plan,script):
    ap=argparse.ArgumentParser();ap.add_argument("--inner",action="store_true");ap.add_argument("--export",action="store_true");ap.add_argument("--write",action="store_true");ap.add_argument("--root",type=Path,default=ROOT);a=ap.parse_args()
    need(a.root.resolve()==ROOT and plan in PLANS,"Wrong experiment")
    if a.inner:print("W31_SESSION "+json.dumps(inner(plan),sort_keys=True),flush=True);return
    leg=old.base.cold.old_boot.prev.prior;ancestor=leg.w22.parent_boot;rt=ancestor.co.project_runtime(ROOT)
    v=p.prev.prev.prev
    paths=(HERE,W30,W29,p.W28,v.W27,v.W26,v.w26.W25,v.w26.prev.W24,v.w26.prev.outer.W23,leg.W22,leg.w22.PARENT,ancestor.LEAVES,ancestor.COLD,ancestor.OBSERVER)
    r=rt.sandbox_run(ROOT,Path(script),label="resource-"+plan,marker="W31_SESSION ",schema="w31-joined-session/v1",scope="source-issued/same-owner/closed-public-return/"+plan,extra_paths=tuple(x.relative_to(ROOT) for x in paths))
    for key,name,label in (("samples","registers","register_capture"),("private","observations","observation_capture")):
        data=json.dumps(r.pop(key),sort_keys=True,separators=(",",":")).encode();r[label]=digest(data)
        if a.export:
            f=CACHE/(plan+"-"+name+".json");need(not f.exists() or f.read_bytes()==data,"Different existing private capture")
            if not f.exists():f.write_bytes(data)
    f=HERE/(plan.upper()+".json");s=json.dumps(r,sort_keys=True,indent=2)+"\n"
    if a.write:f.write_text(s)
    else:need(f.read_text()==s,"Different "+plan+" execution")
    print(plan,"actual Linux public session returned with all eight harts parked and endpoint entry unexecuted",flush=True)

if __name__=="__main__":main("together",__file__)

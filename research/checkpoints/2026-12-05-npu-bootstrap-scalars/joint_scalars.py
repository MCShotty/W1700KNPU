"""Run the current paired PCI caller and the loader-published RV32 image continuously for six nominal SETs."""
import argparse
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import scalar_pair as p
from scalar_pair import HERE,W29,ROOT,CACHE,need,sha,digest,get
import provider_run as old
import pci_prefix as pci
import scalar_trace as observe

MARK="W30_SCALAR_PCI "
SCOPE="checked-W29-W30/paired-PCI-to-real-init-memory-return/six-normal-SET"

def inner():
    legacy=old.base.cold.old_boot.prev.prior.w22.parent_boot;rt=legacy.co.project_runtime(ROOT);stage=rt.stage_boot_module(ROOT);stage.check_sandbox(ROOT,HERE)
    import reader_boot as rb
    imp=legacy.co.scoped(rb,ROOT,stage.INGRESS,"ingress_inputs");parent=imp.parent;test=legacy.co.scoped(rb,ROOT,stage.DELIVERY,"boot_candidate");binding=test.raw.composition
    cp,pa=old.backend();mods=cp.modules(True);need(all(sha(f)==d for f,d,_,_ in mods),"Wrong module cohort")
    sy=get(HERE/"PAIR.json")["build"]["symbols"];oldsy=get(W29/"PAIR.json")["build"]["symbols"];images=p.views();data_rows={};cpu={};samples={}
    with TemporaryDirectory(dir="/tmp") as t:
        elfs,hooks,_=cp.c._dma.make(Path(t),mods);parts,ranges=pci.symbols(elfs,mods)
        for side in ("parent","child"):
            code,data=images[side];plan=list(struct.iter_unpack("<II",data[0x6300:0x6330]))
            h,_=rb.observers(ROOT,parent,test,plan[-1][0]);pre=legacy.co.initial_copy(h.cpu,parent.image,SimpleNamespace(code=code,data=data))
            with stage.hooks(h.cpu) as add:
                obs=old.obs.Trace(h,code,"child",add,oldsy)
                h.check_hooks();h.hart=0;h.cpu.context_restore(h.fresh);need(h.reset()==p.prev.prev.w26.DELAY,"Wrong reset boundary")
                tr=observe.Trace(h,code,side,obs,add,sy)
                peer=old.SixOnly(h,binding,obs,plan[-1][0]);host=pci.execute(elfs,hooks,mods,parts,ranges,peer,data,cp,pa)
                got=tr.result();need(len(obs.rows)==6 and h.clear_count==28672 and len(peer.discovery)==1,"Incorrect guest completion")
                earlier=get(W29/"DELIVERY.json")["cohorts"]["child"]
                need(obs.rows==earlier["requests"] and obs.timeline==earlier["timeline"] and obs.table==earlier["table"],"Changed W29 firmware callback/ABI or wait")
                need([v["request"] for v in peer.frames]==[v["request"] for v in earlier["host"]["frames"]],"Different provider bytes")
                data_rows[side]=dict(pre=pre,**got,wire={v["name"]:dict(api=v["api"],serial=v["serial"],request=v["request"],reply=v["reply"],flags=v["flags"]) for v in obs.rows},
                                     inherited_callbacks=digest(json.dumps(obs.rows,sort_keys=True,separators=(",",":")).encode()),clear_halfwords=h.clear_count)
                samples[side]=tr.gprs;cpu[side]=host
    need(samples["parent"]==samples["child"] and cpu["parent"]==cpu["child"],"Not the same registers or Linux execution")
    fields=("sites","resources","diagnostics","order","wire","inherited_callbacks","clear_halfwords")
    need(all(data_rows["child"][k]==data_rows["parent"][k] for k in fields),"Different scalar/resource/diagnostic results")
    return dict(schema="w30-pci-scalars/v1",scope=SCOPE,pair=sha(HERE/"PAIR.json"),effects=data_rows,host=cpu,samples=samples,physical=False)

if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--inner",action="store_true");ap.add_argument("--write",action="store_true");ap.add_argument("--export",action="store_true");ap.add_argument("--root",type=Path,default=ROOT);a=ap.parse_args()
    need(a.root.resolve()==ROOT,"Wrong checkout")
    if a.inner:print(MARK+json.dumps(inner(),sort_keys=True),flush=True)
    else:
        leg=old.base.cold.old_boot.prev.prior;prev=leg.w22.parent_boot;rt=prev.co.project_runtime(ROOT)
        paths=(HERE,W29,p.prev.W28,p.prev.prev.W27,p.prev.prev.W26,p.prev.prev.w26.W25,p.prev.prev.w26.prev.W24,p.prev.prev.w26.prev.outer.W23,leg.W22,leg.w22.PARENT,prev.LEAVES,prev.COLD,prev.OBSERVER)
        r=rt.sandbox_run(ROOT,Path(__file__),label="scalar-pci",marker=MARK,schema="w30-pci-scalars/v1",scope=SCOPE,extra_paths=tuple(v.relative_to(ROOT) for v in paths))
        v=json.dumps(r.pop("samples"),sort_keys=True,separators=(",",":")).encode()
        if a.export:
            f=CACHE/"scalar-registers.json";need(not f.exists() or f.read_bytes()==v,"Different existing private capture")
            if not f.exists():f.write_bytes(v)
        meta={k:r[k] for k in ("pair","scope","physical")};obs=dict(**meta,schema="w30-effects/v1",cohorts=r["effects"],register_capture=digest(v),previous=sha(W29/"DELIVERY.json"))
        host=dict(**meta,schema="w30-pci/v1",cohorts=r["host"],previous=sha(W29/"PROVIDER.json"),guest_previous=sha(W29/"DELIVERY.json"))
        for name,row in (("EFFECTS",obs),("PCI",host)):
            f=HERE/(name+".json");s=json.dumps(row,sort_keys=True,indent=2)+"\n"
            if a.write:f.write_text(s)
            else:need(f.read_text()==s,"Different "+name)
        print("Both normally constructed PCI hosts reached all six checked guest callbacks and the real initialization return")

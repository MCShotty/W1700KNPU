"""Connect the unmodified TX7 Linux modules to the checked guest for the six fixed software bootstrap deliveries."""
import argparse
import json
from pathlib import Path
import struct
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch
from unicorn import UcError,UC_HOOK_CODE
from elftools.elf.elffile import ELFFile
import delivery_pair as p
from delivery_pair import HERE,ROOT,W28,CACHE,sha,need,get,digest
import setup_boot as base
import callback_trace as obs

MARK="W29_PROVIDER "
SCOPE="normal-only/relocated-provider/checked-RV32/six-SET-replies"
OLD=ROOT/"research/checkpoints/2026-12-03-cold-probe"
TX5=ROOT/"research/checkpoints/2026-12-03-tx5-cold-inflight"
VEC=struct.Struct("<3I")


def backend():
    sys.path.insert(0,str(p.cold.parent.i["HERE"]))
    import cohort7
    sys.path.insert(0,str(OLD))
    import probe_arm
    return cohort7,probe_arm


def bodies(elfs,mod):
    names=("mt76_npu_init","airoha_npu_wlan_init_session","airoha_npu_wlan_init_memory","airoha_npu_wlan_cmd_with_retry")
    out={}
    for f in elfs:
        with f.open("rb") as fp:
            e=ELFFile(fp);t=e.get_section_by_name(".symtab")
            for name in names:
                for hit in t.get_symbol_by_name(name) or ():
                    if not isinstance(hit["st_shndx"],int) or not hit["st_size"]:continue
                    pc=hit["st_value"];n=hit["st_size"];sec=e.get_section(hit["st_shndx"]);off=pc-sec["sh_addr"]
                    data=sec.data()[off:off+n];need(len(data)==n,"Bad linked host extent")
                    out[name]=dict(pc=pc,bytes=n,elf=sha(f),module=mod[f.name],sha256=digest(data))
    need(set(out)==set(names),"Missing compiled host functions");return out


class SixOnly:
    def __init__(self,h,peer,tr,request):
        self.h=h;self.tr=tr;self.ref=peer;self.request=request;self.discovery=[];self.events=[];self.fw_status_masks=[];self.frames=[];self.arm=None
        self.native=peer.native.sequence();need([v[1] for v in self.native]==list(p.ORDER),"Different nominal sequence")

    def wire(self,serial,wire):
        need(self.arm is not None,"Missing host")
        words=list(struct.unpack("<"+"I"*(len(wire)//4),wire));h=self.h
        if len(wire)==80:
            need(not self.discovery and not self.events and serial==1 and words[:2]==[0x3f,0] and words[5]==0,"Only the existing discovery prefix is allowed")
        else:
            need(len(wire)==12 and len(self.events)<6 and words==self.native[len(self.events)] and self.discovery and serial==len(self.events)+2,"Not an issued nominal provider request")
            self.tr.begin(wire,serial)
        arm=self.arm;lr=arm.u.reg_read(self.pa.l.A[30]);before=len(self.events)
        # The existing checked bus forwards exactly these bytes to the same running guest and returns its measured reply.
        ordinary=h.message
        def measured(*args,**kwargs):
            response=ordinary(*args,**kwargs)
            if len(wire)==12:self.tr.guest_reply(response)
            return response
        with patch.object(h,"message",measured):flags,reply=self.peer_type.wire(self,serial,wire)
        if len(wire)==80:
            need(flags==7 and len(reply)==80,"Discovery did not succeed");self.discovery.append(dict(serial=serial,request=digest(wire),reply=digest(reply)))
        else:
            need(len(self.events)==before+1,"The existing transport did not observe the callback")
            self.tr.finish(flags,reply)
            self.frames.append(dict(serial=serial,api=words[1],header=words[0],bytes=len(wire),request=digest(wire),reply=digest(reply),
                                    flags=flags,host_service_link=lr))
        return flags,reply

    def tick(self,*_):raise ValueError("Probe crossed the requested software initialization return")


def host_run(elfs,hooks,parts,pins,peer,plan,identity,cp,pa):
    from probe import Peer
    arm=pa.Probe(elfs,hooks,plan,identity,peer);peer.arm=arm;peer.peer_type=Peer;peer.pa=pa
    u=arm.u;l=pa.l;hc=pa.hc;A=l.A;rows=[];returns=[];mem="airoha_npu_wlan_init_memory";session="airoha_npu_wlan_init_session"
    ctx={};saved_at_return=[];invocations=[]
    for n,r in parts.items():
        pc=r["pc"];need(arm.sym[n][0]==pc and digest(bytes(u.mem_read(pc,r["bytes"])))==r["sha256"],"Host code not from the checked module")
        def enter(vm,at,size,_,n=n):
            link=vm.reg_read(A[30]);sp=vm.reg_read(l.SP)
            if n==mem:
                need(not ctx and "airoha_npu_wlan_init_session" in invocations and vm.reg_read(A[0])==pa.P,"Not the real provider caller")
                prev=parts[session];need(prev["pc"]<=link-4<link<=prev["pc"]+prev["bytes"],"Host call does not originate in the session routine")
                ins=int.from_bytes(vm.mem_read(link-4,4),"little");d=ins&0x3ffffff;dest=link-4+(((d^0x2000000)-0x2000000)<<2)
                need(ins>>26==0x25 and dest==at,"Not the actual AArch64 BL to init_memory")
                ctx.update(link=link,sp=sp,call_word=ins,call_pc=link-4)
            invocations.append(n);rows.append([n,at,link,sp])
        u.hook_add(UC_HOOK_CODE,enter,begin=pc,end=pc)
    # Observe the real caller at function entry and at its resume, not a synthetic return from init_memory.
    def caller(vm,pc,n,_):
        if ctx and pc==ctx["link"]:
            result=hc.s32(vm.reg_read(A[0]));need(result==0 and vm.reg_read(l.SP)==ctx["sp"] and len(peer.frames)==6,"Provider did not complete the six transactions")
            returns.append([pc,vm.reg_read(A[30]),vm.reg_read(l.SP),result]);vm.emu_stop()
    s=parts[session];u.hook_add(UC_HOOK_CODE,caller,begin=s["pc"],end=s["pc"]+s["bytes"]-1)
    for name in (mem,"airoha_npu_wlan_cmd_with_retry"):
        b=parts[name]
        def ret(vm,pc,n,_,name=name):
            if not ctx:return
            word=int.from_bytes(vm.mem_read(pc,4),"little")
            if word&0xfffffc1f==0xd65f0000 and vm.reg_read(A[(word>>5)&31])==ctx["link"]:
                saved_at_return.append([name,pc,vm.reg_read(A[30]),vm.reg_read(l.SP),hc.s32(vm.reg_read(A[0]))])
        u.hook_add(UC_HOOK_CODE,ret,begin=b["pc"],end=b["pc"]+b["bytes"]-1)
    # The provider API receives its existing initialized kernel fixture. Do not simulate a PCI lookup here.
    u.reg_write(A[0],pa.P)
    u.reg_write(l.SP,hc.SPTOP);u.reg_write(A[30],l.END)
    try:u.emu_start(parts[session]["pc"],l.END,count=4500000)
    except UcError as ex:
        pc=u.reg_read(l.PC);raise ValueError("Provider fixture stopped at "+hex(pc)+" after "+str(invocations)+" and "+str(len(peer.frames))+" callback replies") from ex
    need(len(returns)==len(saved_at_return)==1 and len(peer.events)==6 and arm.delays==60 and not arm.allocated,
         "Host left qualified scope: "+str((len(returns),len(saved_at_return),len(peer.events),hex(u.reg_read(l.PC)),arm.delays,arm.allocated)))
    need([e["op"] for e in arm.wires if e["bytes"]==12]==list(p.ORDER),"Did not see all actual host submissions")
    return dict(functions=parts,module_pins=pins,entries=rows,provider_call=ctx,provider_ret=saved_at_return[0],caller_resume=returns[0],
                software_delays=arm.delays,discovery=peer.discovery,frames=peer.frames,outer_probe_returned=False,endpoint_entered=bool(arm.functions["airoha_npu_wlan_bind_endpoint_session"]),
                simulated_kernel_services=True,host_entry=session,mt76_probe_executed=False)


def inner():
    old=base.cold.old_boot.prev.prior.w22.parent_boot;rt=old.co.project_runtime(ROOT);stage=rt.stage_boot_module(ROOT);stage.check_sandbox(ROOT,HERE)
    import reader_boot as rb
    imp=old.co.scoped(rb,ROOT,stage.INGRESS,"ingress_inputs");parent=imp.parent;test=old.co.scoped(rb,ROOT,stage.DELIVERY,"boot_candidate");binding=test.raw.composition
    cp,pa=backend();mods=cp.modules(True);pins={f.name:d for f,d,_,_ in mods};need(all(sha(f)==d for f,d,_,_ in mods),"Unpinned module")
    sy=get(HERE/"PAIR.json")["build"]["symbols"];images=p.views();rows={};samples={};packets={}
    with TemporaryDirectory(dir="/tmp") as t:
        elfs,hooks,_=cp.c._dma.make(Path(t),mods);parts=bodies(elfs,{f.name:pin for f,(_,pin,_,_) in zip(elfs,mods,strict=True)})
        for side in ("parent","child"):
            code,data=images[side];plan=list(struct.iter_unpack("<II",data[0x6300:0x6330]));identity=struct.unpack_from("<Q",data,0x63a0)[0]
            h,_=rb.observers(ROOT,parent,test,plan[-1][0]);pre=old.co.initial_copy(h.cpu,parent.image,SimpleNamespace(code=code,data=data))
            with stage.hooks(h.cpu) as add:
                tr=obs.Trace(h,code,side,add,sy);h.check_hooks();h.hart=0;h.cpu.context_restore(h.fresh)
                waitpc=h.reset();need(waitpc==p.prev.w26.DELAY,"Wrong fresh reset boundary")
                bus=SixOnly(h,binding,tr,plan[-1][0]);host=host_run(elfs,hooks,parts,pins,bus,plan,identity,cp,pa)
                need([r["api"] for r in tr.rows]==list(p.ORDER) and not host["endpoint_entered"],"Wrong selected routes or host stop")
                need(h.clear_count==0x7000,"The original first resident clear did not complete")
                rows[side]=dict(pre=pre,host=host,requests=tr.rows,timeline=tr.timeline,table=tr.table,clear_halfwords=h.clear_count,reset_stop=waitpc)
                samples[side]=tr.samples;packets[side]=tr.packets
    need(rows["parent"]["host"]==rows["child"]["host"] and samples["parent"]==samples["child"],"Host replies or complete GPR cutpoints changed: "+str([
        (k,cut,i) for k in samples["parent"] for cut,x in samples["parent"][k].items() for i,(j,v) in enumerate(zip(x,samples["child"][k][cut])) if j!=v][:8]))
    need(rows["parent"]["timeline"]==rows["child"]["timeline"],"Six-step ordering changed")
    return dict(schema="w29-provider/v1",scope=SCOPE,pair=sha(HERE/"PAIR.json"),source_lock=sha(ROOT/"firmware/source-lock.json"),
                cohorts=rows,samples=samples,packets=packets,physical=False,observer_writes=False,fixture_sequence_sent=False,
                notes="The existing register service models transportation and IRQ8 delivery, not a physical interrupt. The AArch64 caller is paused after the real init_memory return.")


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--inner",action="store_true");ap.add_argument("--write",action="store_true");ap.add_argument("--export",action="store_true")
    ap.add_argument("--root",type=Path,default=ROOT);a=ap.parse_args();need(a.root.resolve()==ROOT,"Wrong checkout")
    if a.inner:print(MARK+json.dumps(inner(),sort_keys=True),flush=True)
    else:
        legacy=base.cold.old_boot.prev.prior;old=legacy.w22.parent_boot;rt=old.co.project_runtime(ROOT)
        paths=(HERE,W28,p.prev.W27,p.prev.W26,p.prev.w26.W25,p.prev.w26.prev.W24,p.prev.w26.prev.outer.W23,legacy.W22,legacy.w22.PARENT,old.LEAVES,old.COLD,old.OBSERVER)
        r=rt.sandbox_run(ROOT,Path(__file__),label="bootstrap-delivery",marker=MARK,schema="w29-provider/v1",scope=SCOPE,extra_paths=tuple(v.relative_to(ROOT) for v in paths))
        raw=json.dumps(r.pop("samples"),sort_keys=True,separators=(",",":")).encode();r["register_capture"]=digest(raw)
        packets=json.dumps(r.pop("packets"),sort_keys=True,separators=(",",":")).encode();r["packet_capture"]=digest(packets)
        if a.export:
            f=CACHE/"callback-registers.json";need(not f.exists() or f.read_bytes()==raw,"Different private register record")
            if not f.exists():f.write_bytes(raw)
            f=CACHE/"callback-packets.json";need(not f.exists() or f.read_bytes()==packets,"Different private packet record")
            if not f.exists():f.write_bytes(packets)
        out=HERE/"DELIVERY.json";s=json.dumps(r,sort_keys=True,indent=2)+"\n"
        if a.write:out.write_text(s)
        else:need(out.read_text()==s,"Different joined provider delivery")
        print("The actual compiled Linux provider returned after six synchronous checked RV32 callbacks on both images")

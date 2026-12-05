"""Independently reduce measured positive host, wire, native-register and wait evidence."""
import argparse
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
from elftools.elf.elffile import ELFFile
import delivery_pair as p
from delivery_pair import HERE, W28, CACHE, BASE, sha, digest, get, need
import provider_run as host

CUTS=("wrapper","implementation","implementation-link","wrapper-ret","binding-link")

def common():
    r=get(HERE/"DELIVERY.json");b=get(HERE/"PAIR.json")
    need(r["pair"]==sha(HERE/"PAIR.json") and r["physical"] is False and r["observer_writes"] is False and r["fixture_sequence_sent"] is False,"Wrong delivery")
    need(set(r["cohorts"])=={"parent","child"},"Incomplete delivery")
    for side,gen in (("parent",get(W28/"PAIR.json")),("child",b)):
        d=r["cohorts"][side];rec=gen["loader"]["rows"]["candidate"]
        need(d["pre"]["code"]["sha256"]==rec["copied"] and d["pre"]["runtime_data"]["sha256"]==rec["runtime_data"],"Different loader copy reached reset")
    return r,b

def provider(export):
    r,_=common();a=r["cohorts"]["parent"]["host"];need(a==r["cohorts"]["child"]["host"],"Inconsistent host executions")
    cp,_=host.backend();mods=cp.modules(True);pins={f.name:x for f,x,_,_ in mods}
    need(pins==a["module_pins"] and all(sha(f)==v for f,v,_,_ in mods),"Module provenance changed")
    session="airoha_npu_wlan_init_session";mem="airoha_npu_wlan_init_memory";cmd="airoha_npu_wlan_cmd_with_retry"
    with TemporaryDirectory(dir="/dev/shm") as t:
        elfs,_,_=cp.c._dma.make(Path(t),mods);parts=host.bodies(elfs,{f.name:v for f,(_,v,_,_) in zip(elfs,mods,strict=True)})
        need(parts==a["functions"],"Relocated host text differs");f,=[f for f in elfs if sha(f)==parts[mem]["elf"]];raw=f.read_bytes()
        with f.open("rb") as fp:
            e=ELFFile(fp);need(e.elfclass==64 and e.little_endian and e["e_machine"]=="EM_AARCH64","Wrong host ELF")
            def word(pc):
                hits=[s for s in e.iter_sections() if s["sh_flags"]&4 and s["sh_addr"]<=pc<=s["sh_addr"]+s["sh_size"]-4]
                s,=hits;return struct.unpack_from("<I",s.data(),pc-s["sh_addr"])[0]
            c=a["provider_call"];x=c["call_pc"];bl=word(x);ret=a["provider_ret"];resume=a["caller_resume"]
            need(bl>>26==0x25 and bl==c["call_word"] and x+4==c["link"] and x+((((bl&0x3ffffff)^0x2000000)-0x2000000)<<2)==parts[mem]["pc"],"Not the measured BL")
            need(parts[session]["pc"]<=x<parts[session]["pc"]+parts[session]["bytes"] and parts[mem]["pc"]<=ret[1]<parts[mem]["pc"]+parts[mem]["bytes"] and word(ret[1])==0xd65f03c0,"Not a genuine RET x30")
            need(ret==[mem,ret[1],c["link"],c["sp"],0] and resume==[c["link"],c["link"],c["sp"],0],"Incorrect true link/stack/result")
    entries=a["entries"];need([v[0] for v in entries]==[session,mem]+[cmd]*6 and a["host_entry"]==session and all(not a[k] for k in ("outer_probe_returned","mt76_probe_executed","endpoint_entered")) and a["simulated_kernel_services"],"Incorrect source of frames")
    need(len(a["discovery"])==1 and [v["api"] for v in a["frames"]]==list(p.ORDER),"Wrong provider sequence")
    if export:
        dest=CACHE/"provider.elf";need(not dest.exists() or dest.read_bytes()==raw,"Different private host ELF")
        if not dest.exists():dest.write_bytes(raw)
    probe=get(host.OLD/"PROBE.json");tx5=get(host.TX5/"COLD.json")
    older=[digest(struct.pack("<3I",*v)) for v in probe["setup"]]
    need(probe["provider"]==parts[mem]["module"] and older==[v["request"] for v in a["frames"]],"Older compiled provider cohort does not corroborate requests")
    need(tx5["bootstrap_callbacks"]==6 and "composition.boot.setup(h,run_clear=True)" in (host.TX5/"cold_bus.py").read_text(),"Wrong TX5P1 bootstrap route")
    return dict(delivery=sha(HERE/"DELIVERY.json"),module=parts[mem]["module"],elf=parts[mem]["elf"],host_entry=session,provider_call_pc=x,provider_ret_pc=ret[1],caller_resume_pc=resume[0],result=0,
                original_functions=parts,command_entries=6,earlier_probe=sha(host.OLD/"PROBE.json"),earlier_frame_digests=older,tx5_fixture=sha(host.TX5/"cold_bus.py"),tx5_report=sha(host.TX5/"COLD.json"),physical=False)

def measured():
    r,b=common();rg=CACHE/"callback-registers.json";pk=CACHE/"callback-packets.json"
    need(sha(rg)==r["register_capture"] and sha(pk)==r["packet_capture"],"Wrong private evidence")
    regs=get(rg);pack=get(pk);sy=b["build"]["symbols"];out={};wire={};wait={};ims=p.views()
    need(regs["parent"]==regs["child"] and pack["parent"]==pack["child"],"Full snapshots differ")
    for side,d in r["cohorts"].items():
        code=ims[side][0];rows={};packets={};frames=d["host"]["frames"]
        def u(pc,n):return int.from_bytes(code[pc-BASE:pc-BASE+n],"little")
        need([v["api"] for v in d["requests"]]==list(p.ORDER) and len(frames)==6,"Wrong order")
        for row,frame in zip(d["requests"],frames,strict=True):
            key=row["name"];api,entry,n,width,call,impl=p.SPEC[key];ev=row["events"];labels=[v[0] for v in ev]
            def event(name):v,=[e for e in ev if e[0]==name];return v
            exact=["public-irq","binding","npu_bootstrap_begin","table-read","dispatch","wrapper"]
            if key=="txcheck":exact+=["pre-diagnostic-call","pre-diagnostic-link"]
            if side=="child":exact+=["C-reader"]
            exact+=["value-read","implementation"]
            if key=="txcheck":exact+=["resident-store"]
            exact+=["implementation-link","wrapper-ret","binding-link","npu_bootstrap_finish","reply-store","mailbox-return"]
            need(labels==exact and d["table"][key]==dict(initial="wrapper",writes=[]),"Different handler or table sequence")
            need(frame["api"]==api==row["api"] and frame["serial"]==row["serial"] and frame["flags"]==row["flags"]==7 and frame["bytes"]==row["bytes"]==12,"Wrong frame")
            blobs={k:bytes.fromhex(v) for k,v in pack[side][key].items()};raw=blobs["local"]
            need(len(raw)==12 and blobs==dict(provider=raw,local=raw,reply=raw) and digest(raw)==frame["request"]==row["request"]==row["snapshot"]==row["reply"]==frame["reply"],"Different bytes at boundary")
            header,op,_=struct.unpack("<3I",raw);need((header,op)==(frame["header"],api),"Mismatched serialization")
            ld,=row["loads"];v=raw[8:8+width];pc=sy["w29_read_"+("byte" if width==1 else "word")]["pc"] if side=="child" else (call-2 if key=="txcheck" else entry)
            need(ld==dict(width=width,offset=8,pc=pc,value_sha256=digest(v)),"Wrong typed load")
            g=regs[side][key];cut=row["cuts"];need(set(g)==set(cut)==set(CUTS),"Unmeasured cut")
            for c in CUTS:
                vec=g[c];need(len(vec)==32 and vec[0]==0 and cut[c]==dict(gpr=digest(struct.pack("<32I",*vec)),ra=vec[1],sp=vec[2]),"Unverified register vector")
            disp=row["dispatch"];link=disp["link"]
            need(disp["pc"]==link-2 and disp["size"]==2 and disp["target"]==entry and u(link-2,2)==disp["word"] and disp["word"]&0xf07f==0x9002,"Unsupported dispatch instruction")
            rn=(disp["word"]>>7)&31;need(g["wrapper"][rn]==entry and event("table-read")[2]==entry and g["wrapper"][1]==link,"Wrong dispatched function/link")
            need(event("implementation")[1:]==[impl,call+4] and g["implementation"][10]==int.from_bytes(v,"little") and g["implementation"][1]==g["implementation-link"][1]==call+4,"Wrong implementation argument/link")
            need(g["wrapper-ret"]==g["binding-link"] and g["binding-link"][1]==row["ret_target"]==link and g["binding-link"][2]==g["wrapper"][2] and g["binding-link"][10]==1,"Wrong native return")
            need(event("reply-store")[2:]==[4,7] and event("mailbox-return")==["mailbox-return",7],"Missing completed guest exchange")
            rows[key]=dict(api=api,dispatch_pc=disp["pc"],target=entry,link=link,implementation=impl,implementation_ra=call+4,handled=1,cuts={c:cut[c]["gpr"] for c in CUTS},table_writes=0)
            packets[key]=dict(serial=row["serial"],api=api,bytes=12,width=width,load_pc=pc,request=digest(raw),value_digest=digest(v),reply=frame["reply"],flags=7)
        out[side]=rows;wire[side]=packets
        timeline=d["timeline"];sub=timeline.index(["submit",32,3]);end=timeline.index(["reply",32,3]);during=timeline[sub:end+1]
        need([x[0] for x in during]==["submit","store","guest-reply","mailbox-return","wait","builder-read","reply"],"Wrong TXcheck chronology")
        store,reply,ret,delay,reread=during[1:6];tx=d["requests"][1];diag=[v for v in tx["events"] if v[0].startswith("pre-diagnostic")]
        need(diag==[["pre-diagnostic-call",0x8400fba0,0x8400fba4],["pre-diagnostic-link",0x8400fba4,0x8400fba4]],"Incorrect diagnostic link")
        publish,=[v for v in tx["events"] if v[0]=="resident-store"]
        need(store[1]==0x8400e320 and publish[1:]==store[1:] and store[2]==reread[2] and store[2] not in ("zero",tx["loads"][0]["value_sha256"]) and delay[2]==100 and d["clear_halfwords"]==28672,"Incorrect positive resident wait")
        need(timeline[:2]==[["store",timeline[0][1],"zero"],["builder-read",0x84004f0a,"zero"]] and reread[1]==0x84004f16 and ret==["mailbox-return",32,7],"Wrong initial/final reads")
        wait[side]=dict(events=during,diagnostic=diag,before=timeline[:2],clear_halfwords=d["clear_halfwords"],setter_input=tx["loads"][0]["value_sha256"],resident_value=store[2])
    need(out["parent"]==out["child"] and wait["parent"]==wait["child"],"Changed native boundary or timing")
    core=dict(delivery=sha(HERE/"DELIVERY.json"),physical=False)
    return {"abi":dict(**core,cohorts=out,cuts=list(CUTS),complete_vectors_per_image=30,register_capture=sha(rg)),
            "wire":dict(**core,cohorts=wire,packet_capture=sha(pk),sequence=list(p.ORDER),one_guest_per_side=True),
            "wait":dict(**core,cohorts=wait,source_registration_observed=False,device_retirement=False)}

if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("kind",choices=("provider","measurements"));ap.add_argument("--write",action="store_true");ap.add_argument("--export",action="store_true");a=ap.parse_args()
    rows={"provider":provider(a.export)} if a.kind=="provider" else measured()
    for name,row in rows.items():
        out=HERE/(name.upper()+".json");s=json.dumps(row,sort_keys=True,indent=2)+"\n"
        if a.write:out.write_text(s)
        else:need(out.read_text()==s,"Different "+name+" evidence")
        print(name,"verified")

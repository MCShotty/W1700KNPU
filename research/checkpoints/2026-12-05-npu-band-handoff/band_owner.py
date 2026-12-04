"""Observe CPU admission and service entry across a verified 339-exchange replay."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
from unittest.mock import patch

from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn import riscv_const as rv

HERE=Path(__file__).resolve().parent
COLD=HERE.with_name("2026-12-04-npu-cold-admission")
sys.path.insert(0,str(COLD))
import capture_gate as gate
from capture_gate import get,need,sha

BASE=0x84000000
CELLS={
    "start":(0x3e904708,4),"selected_mode":(0x3e9046f8,1),"core2_mode":(0x3e9046f9,1),
    "core2_enable":(0x3e9046fa,1),"core2_idle":(0x3e9046f7,1),"service":(0x3e9046f0,4),
    "feature":(0x3e90472c,1),"writer_flag":(0x3e9046f5,1)}
SITES={"worker":0x8400ec48,"hart2_entry":0x8400ee0a,"native_copy_service":0x8400e87a,"receive_service":0x84009da4,
       "forward":0x8400f1ea,"index":0x8400f1b4,"receive_pop_call":0x84009e74,
       "batch_index_call":0x84009f58,"partial_index_call":0x84009f9e,"forward_call":0x84009eb6}


def snapshot(vm):
    # These are initialized SRAM cells, not reads from the register block to which a cell points.
    return {k:int.from_bytes(vm.mem_read(a,n),"little") for k,(a,n) in CELLS.items()}


def inner():
    stock=get(COLD/"GATE_OWNER.json");raw=gate.owner.I["RAW"];m=get(raw/"manifest.json")
    code=(raw/"CODE.bin").read_bytes()
    need(sha256(code).hexdigest()==stock["code"],"Different selected firmware")
    desc={k:dict(address=v) for k,v in SITES.items()}
    for k in ("gate_core2_startup","gate_core2_outer","gate_core2_idle"):
        item,=[q for q in m["hooks"] if q["symbol"]==k]
        desc[k]=dict(address=item["target"]);desc[k+"_site"]=dict(address=item["site"])
    expected=get(gate.owner.BASE/"proof/trial-01/wire.json")
    phase={"at":"before-first-wire"};observed={};refs=[];hooks=[];writes=[];changes=[];samples={}
    arcs=Counter();visit=Counter();first={};rows=[];counts=Counter()
    def attach(h):
        cpu=h.cpu
        for name,row in desc.items():
            pc=row["address"];word=bytes(cpu.mem_read(pc,4))
            need(word==code[pc-BASE:pc-BASE+4],"PC is not from the selected publication")
            row["first_word"]=int.from_bytes(word,"little")
            def at(vm,loc,n,_,label=name):
                visit[(h.hart,label)]+=1
                first.setdefault((h.hart,label),phase["at"])
            hooks.append(cpu.hook_add(UC_HOOK_CODE,at,begin=pc,end=pc))
        def store(vm,op,a,n,value,_):
            match=[k for k,(lo,size) in CELLS.items() if a<lo+size and lo<a+n]
            if not match:return
            pc=vm.reg_read(rv.UC_RISCV_REG_PC)
            need(BASE<=pc<BASE+len(code),"Band cell write outside selected code")
            counts[phase["at"]]+=1
            key=(a,n,pc,h.hart);arcs[key]+=1
            need(len(writes)<12000,"Unbounded write capture")
            writes.append(dict(at=phase["at"],hart=h.hart,pc=pc,address=a,width=n,value=value&((1<<(8*n))-1),cells=match))
        # Intervals are disjoint so a single architectural store is not counted twice.
        for lo,hi in ((0x3e9046f0,0x3e90472c),):
            hooks.append(cpu.hook_add(UC_HOOK_MEM_WRITE,store,begin=lo,end=hi))
    def sample(vm,at):
        cur=snapshot(vm)
        changed={k:v for k,v in cur.items() if observed.get(k)!=v}
        if changed:changes.append(dict(at=at,values=changed))
        observed.update(cur)
        return cur
    peer=gate.owner.c._dma.Peer;original=peer.wire
    def watch(self,serial,req):
        vm=self.h.cpu
        if not refs:refs.append(vm);attach(self.h)
        need(refs[0] is vm and len(rows)+1==serial,"Different native owner")
        before=sample(vm,f"{serial}.before");phase["at"]=str(serial)
        flag,reply=original(self,serial,req)
        after=sample(vm,f"{serial}.after");phase["at"]=f"after-{serial}"
        need([serial,req.hex(),flag,reply.hex()]==expected[serial-1],"Wire/reply differs")
        rows.append(dict(n=serial,request=sha256(req).hexdigest(),reply=sha256(reply).hexdigest(),flag=flag))
        if serial in (1,8,9,10,300,301,304,305,312,314,337,338,339):samples[str(serial)]=dict(before=before,after=after)
        return flag,reply
    with patch.object(peer,"wire",watch):verified=gate.inner()
    need(verified==stock and len(rows)==339,"Underlying selected cold owner differed")
    terminal=sample(refs[0],"terminal")
    wire_sha=sha256(json.dumps(rows,separators=(",",":"),sort_keys=True).encode()).hexdigest()
    return dict(code=stock["code"],gate_owner=sha(COLD/"GATE_OWNER.json"),wire=stock["wire"],matched=len(rows),wire_summary=wire_sha,
                cells={k:list(v) for k,v in CELLS.items()},sites=desc,changes=changes,samples=samples,terminal=terminal,
                writes=writes,observed_writes=len(writes),observed_entries=[dict(hart=h,name=k,count=n,first=first[h,k]) for (h,k),n in sorted(visit.items())],
                terminal_barrier=stock["terminal"]["barrier"],
                physical=False,observer_guest_writes=False,observer_mmio_reads=False,
                scope="From first mailbox callback to terminal same-CPU sampling. Accelerated RRO intervals suspend Python hooks; adjacent SRAM snapshots retained. Not proof about pre-wire execution, hardware traffic or external retirement.")


def control_summary(r):
    stock=get(COLD/"GATE_OWNER.json")
    need(r["matched"]==339 and r["gate_owner"]==sha(COLD/"GATE_OWNER.json") and r["wire"]==stock["wire"] and
         r["code"]==stock["code"] and r["terminal_barrier"]==stock["terminal"]["barrier"] and not r["observer_guest_writes"],"Different selected owner")
    subset=lambda d:{k:d[k] for k in CELLS if k in d}
    wire=get(gate.owner.BASE/"proof/trial-01/wire.json")
    rows=[dict(n=n,request=sha256(bytes.fromhex(q)).hexdigest(),reply=sha256(bytes.fromhex(a)).hexdigest(),flag=fl) for n,q,fl,a in wire]
    need(sha256(json.dumps(rows,separators=(",",":"),sort_keys=True).encode()).hexdigest()==r["wire_summary"],"Different request/reply lineage")
    changes=[dict(at=c["at"],values=subset(c["values"])) for c in r["changes"] if subset(c["values"])]
    samples={n:{k:subset(v) for k,v in row.items()} for n,row in r["samples"].items()}
    return dict(matched=339,wire=r["wire"],wire_summary=r["wire_summary"],gate_owner=r["gate_owner"],code=r["code"],
                changes=changes,samples=samples,terminal=subset(r["terminal"]),terminal_barrier=r["terminal_barrier"],
                observed_pc_entries=r.get("observed_entries",r.get("retired_sites",[])),physical=False,observer_writes=False,
                scope="First wire through terminal SRAM observations; code hooks observe entry, not retirement, and are suspended during accelerated RRO intervals. No external-engine or address-binding claim.")


if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--inner",action="store_true");p.add_argument("--write",action="store_true");p.add_argument("--verified-log",type=Path);a=p.parse_args()
    if a.inner:print("RESULT "+json.dumps(inner(),sort_keys=True),flush=True)
    else:
        if a.verified_log:
            lines=a.verified_log.read_text().splitlines()
            need(any("Finished with result: success" in l for l in lines),"No successful isolated service result")
            row,=[json.loads(l[7:]) for l in lines if l.startswith("RESULT ")];result=control_summary(row)
        else:
            with patch.object(gate.stage,"__file__",__file__):result=control_summary(gate.stage.run())
        s=json.dumps(result,sort_keys=True,indent=2)+"\n";dest=HERE/"CONTROL_OWNER.json"
        if a.write:dest.write_text(s)
        else:need(dest.read_bytes()==s.encode(),"Different selected band-owner trace")
        print("Matched all",result["matched"],"control replies;",len(result["changes"]),"control-state observations changed")

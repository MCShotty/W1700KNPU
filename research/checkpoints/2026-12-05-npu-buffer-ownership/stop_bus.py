"""Observe the whole selected CPU callback, including callees outside the named STOP functions."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
from unittest.mock import patch
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ
from unicorn import riscv_const as rv

HERE=Path(__file__).resolve().parent
PARENT=HERE.with_name("2026-12-05-npu-rx-startup-integration")
sys.path.insert(0,str(PARENT))
import stop_owner as stop
from stop_owner import need, get, sha


def monitored():
    ppe=get(PARENT/"PPE_NATIVE.json")
    addresses={int(x,16) for r in ppe["cases"].values() for x in r["reads"] if int(x,16)<0x30000000}
    for group in ppe["config_write_addresses"].values():
        addresses.update(int(x,16) if isinstance(x,str) else x for x in group)
    return dict(gdma={0x1fb30204}|{0x1fb30000+16*c+k for c in (0,1,3) for k in (0,4,8)},
                ppe_observed={a for a in addresses if a<0x30000000},
                rx_ring_publication={0x1fb50908,0x1fb5090c,0x1fb50918,0x1fb5091c},
                host_ring_configuration={0x1ec0d000+k for k in (0xa0,0xa4,0xb0,0xb4,0x180,0x190)})


def inner():
    old = get(PARENT/"STOP_OWNER.json"); observed={}
    baseline_trace=stop.trace
    monitors=monitored()
    def surround(cpu,regions,code,invoke,fields,request,alias,hart):
        serial=8+len(observed);need(serial in (8,9,10),"Unexpected callback")
        def bounded():
            regions_count=Counter();outside=Counter();matches={k:[] for k in monitors}
            fetched=Counter();scope=Counter();harts=Counter();seen=[];writes=[]
            addr_digest=sha256();pc_digest=sha256();last=None;steps=0
            def at(vm,pc,n,_):
                nonlocal last,steps
                h=hart();steps+=1
                if not seen:seen.append(pc)
                last=pc;fetched[pc]+=1;harts[h]+=1;pc_digest.update(struct.pack("<III",h,pc,n))
            def mem(vm,op,a,n,value,_):
                h,pc=hart(),vm.reg_read(rv.UC_RISCV_REG_PC);direction="r" if op==UC_MEM_READ else "w"
                if stop.BASE<=a and a+n<=stop.BASE+len(code):region="code-or-local-stack"
                elif 0x3e800000<=a and a+n<=0x3ea00000:region="sram"
                elif alias<=a and a+n<=alias+80:region="bound-packet"
                else:
                    region="external-or-other"
                    outside[(direction,a,n)]+=1
                    if direction=="w":
                        offset=pc-stop.BASE
                        half=int.from_bytes(code[offset:offset+2],"little");length=4 if half&3==3 else 2
                        need(0<=offset<len(code)-length and bytes(vm.mem_read(pc,length))==code[offset:offset+length],"External store not in selected CODE")
                        writes.append(dict(hart=h,pc=pc,address=a,width=n,value=value&((1<<(8*n))-1),
                                           instruction=int.from_bytes(code[offset:offset+length],"little")))
                owner=next((name for name,(lo,hi) in regions.items() if lo<=pc<hi),"outside-named-functions")
                scope[owner]+=1;regions_count[region,direction]+=1
                addr_digest.update(struct.pack("<IIII?",h,pc,a,n,direction=="w"))
                for k,values in monitors.items():
                    if any(a<val+4 and val<a+n for val in values):matches[k].append([h,pc,direction,a,n])
            handles=[cpu.hook_add(UC_HOOK_CODE,at),cpu.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,mem)]
            try:result=invoke()
            finally:
                for k in handles[::-1]:cpu.hook_del(k)
            gates={name:fetched[lo] for name,(lo,_) in regions.items()}
            need(steps and scope["outside-named-functions"] and gates["npu_emulation_mailbox"]==gates["npu_control_v2_dispatch_gate"]==1,
                 "Missing full callback boundary")
            observed[str(serial)]=dict(first_pc=seen[0],last_pc=last,observed_instructions=steps,distinct_pcs=len(fetched),
                pc_sha256=pc_digest.hexdigest(),cpu_harts=dict(harts),access_sha256=addr_digest.hexdigest(),data_accesses=sum(regions_count.values()),
                per_class=[dict(region=k[0],operation=k[1],count=n) for k,n in sorted(regions_count.items())],
                per_named_function=dict(scope),named_entries=gates,
                external_or_other=[dict(operation=op,address=a,width=n,count=z) for (op,a,n),z in sorted(outside.items())],external_writes=writes,
                engine_register_intersections=matches)
            return result
        return baseline_trace(cpu,regions,code,bounded,fields,request,alias,hart)
    with patch.object(stop,"trace",surround):history=stop.inner()
    need(history==old and set(observed)=={"8","9","10"},"Changed prior wire, selected owner or observed state")
    platform=HERE.parents[2]/"tests/npu/admission-platform-emulation.c"
    need("write32(0x0c200004u, source + 1);" in platform.read_text(),"Different selected IRQ-completion implementation")
    for near,row in observed.items():
        write,=[w for w in row["external_writes"] if w["address"]==0x0c200004]
        source=old["traces"][near]["irq"]["source"]
        need(source==8 and (write["hart"],write["width"],write["value"])==(0,4,source+1),"Wrong selected IRQ completion")
    return dict(selected=old["code"],stop=sha(PARENT/"STOP_OWNER.json"),full_owner=old["full_owner"],matched=10,stopped_before=11,
                monitors={k:sorted(z) for k,z in monitors.items()},callbacks=observed,irq_source_sha256=sha(platform),physical=False,observer_guest_writes=False,
                scope="All emulated data accesses in each complete selected wire callback, not independent bus masters or a running device generation.")


if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--inner",action="store_true");p.add_argument("--write",action="store_true");a=p.parse_args()
    if a.inner:print("RESULT "+json.dumps(inner(),sort_keys=True),flush=True)
    else:
        with patch.object(stop.stage,"__file__",__file__):r=stop.stage.run()
        s=json.dumps(r,sort_keys=True,indent=2)+"\n";path=HERE/"STOP_BUS.json"
        if a.write:path.write_text(s)
        else:need(path.read_bytes()==s.encode(),"Different full callback access trace")
        print("BIND, STOP and STATUS whole CPU callback data traces matched the selected owner")

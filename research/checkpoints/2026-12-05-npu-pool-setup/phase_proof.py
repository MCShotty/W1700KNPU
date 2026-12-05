"""Reconcile each observed 32-register transition with the exact original instructions and timings."""
import argparse
import json
import struct
import setup_pair as p
from setup_pair import HERE,BASE,CACHE,get,need,sha,digest
from setup_boot import GP,FIELDS


def phases():
    b=get(HERE/"BOOT.json");pair=get(HERE/"PAIR.json")["build"];cap=CACHE/"cold-registers.json";need(sha(cap)==b["register_capture"],"Bad raw capture")
    regs=get(cap);leaf=get(HERE/"LEAF.json");rows={}
    for side in ("parent","child"):
        stages=b["phases"][side]["stages"];need(set(stages)==set(p.PATHS)-{"stand"},"Missing full-register stages");rows[side]={}
        for k,samples in regs[side].items():
            a,z=samples["before"],samples["after"];need(len(a)==len(z)==32 and a[0]==z[0]==0 and a[3]==GP,"Invalid input register file")
            want=a.copy()
            if k=="boot":want[2]=(a[2]-16)&0xffffffff;want[10]=0x8a;want[14]=0x3e901eb4;want[15]=0x3e901ebe
            elif k=="finish":want[15]=0x3e901f38
            need(z==want and all(stages[k][n]==dict(gpr=digest(struct.pack("<32I",*v)),sp=v[2],ra=v[1]) for n,v in samples.items()),"Different original transition: "+k)
            rows[side][k]=dict(changed=[i for i in range(32) if a[i]!=z[i]],before=stages[k]["before"]["gpr"],after=stages[k]["after"]["gpr"])
        ev=b["phases"][side]["stores"];need([v["cell"] for v in ev]==list(FIELDS),"Fixed writes changed order")
        for x in ev:
            n,native,phase,value=FIELDS[x["cell"]];fn=pair["symbols"]["w28_"+p.PATHS[phase][2]];pc=x["pc"]
            need(x["width"]==n and x["phase"]==phase and x["value"]==value and (pc==native if side=="parent" else fn["pc"]<=pc<fn["pc"]+fn["bytes"]),"Incorrect fixed-store provenance")
    need(rows["parent"]==rows["child"],"Different before/after snapshots")
    samples=0
    for key,sets in leaf["cases"].items():
        for side,rec in sets.items():
            for a,z in zip(rec["entries"],rec["joins"],strict=True):
                want=a.copy();want[11:16]=[28,29,19,20,0x3e901bc4];need(z==want,"Incorrect standalone return state")
                if side=="child":samples+=1
    return dict(boot=sha(HERE/"BOOT.json"),leaf=sha(HERE/"LEAF.json"),capture=sha(cap),cohorts=rows,cold_joins_per_image=5,
                vectors_per_image=10,registers_per_vector=32,standalone_joins_per_image=samples,fixed_stores_per_cold=15,physical=False)


def wait():
    b=get(HERE/"BOOT.json");ims=p.views();obs=b["resident"];need(obs["parent"]==obs["child"],"Different pointer history")
    events=obs["child"];need([e[0] for e in events]==["published","guest-store","builder-read","guest-store","native-wait","builder-read"],"Unexpected chronology")
    need(events[:3]==[["published","zero"],["guest-store",0,0x84000096,"zero"],["builder-read",0,0x84004f0a,"zero"]],"Not the original unresolved read")
    token=events[3][-1];need(len(token)==64 and events[3]==["guest-store",0,0x8400e320,token] and
                             events[4:]==[["native-wait",0,p.w26.DELAY,100],["builder-read",0,0x84004f16,token]],"No matching guest publication")
    words={}
    for side,(code,_) in ims.items():
        word=lambda pc,n:int.from_bytes(code[pc-BASE:pc-BASE+n],"little")
        store=word(0x8400e320,4);imm=((store>>25)<<5)|((store>>7)&31)
        need((store&0x707f,imm,store>>15&31,store>>20&31)==(0x2023,0x380,14,15),"Different native callback store")
        need(code[0x4f12:0x4f16]==p.cold.image.jal(0x84004f12,p.w26.DELAY,1),"Wait not called with native link")
        need(word(0x84004f0a,2)==word(0x84004f16,2) and word(0x84004f0a,2)&0xe003==0x4000,"Different resident load encoding")
        words[side]=store
    return dict(boot=sha(HERE/"BOOT.json"),pair=sha(HERE/"PAIR.json"),cell=0x3e90469c,writer_function=0x8400e30e,
                writer_site=0x8400e320,linked_words=words,writer_before_delay=True,wait_argument=100,pointer_hash=token,events=events,
                scope="CPU observation at a known bootstrap callback store. No physical mapping, hardware signal, or device completion is inferred.",physical=False)


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("kind",choices=("phases","wait"));ap.add_argument("--write",action="store_true");a=ap.parse_args()
    r={"phases":phases,"wait":wait}[a.kind]();s=json.dumps(r,sort_keys=True,indent=2)+"\n";dest=HERE/(a.kind.upper()+".json")
    if a.write:dest.write_text(s)
    else:need(dest.read_text()==s,"Different "+a.kind+" evidence")
    print(a.kind,"verified")

"""Independently reduce the cold observations into an ordered, logical table-publication receipt."""
import argparse
from hashlib import sha256
import json
import struct
import pool_pair as p
from pool_pair import HERE,get,sha,digest,need


def fill(name,n):
    e=sha256();content=sha256()
    for i in range(n):
        val=0 if name=="zero" else i
        e.update(struct.pack("<IH",2*i,val));content.update(struct.pack("<H",val))
    return ["fill",name,n,e.hexdigest()],content.hexdigest()


def verify():
    b=get(HERE/"BOOT.json");pair=get(HERE/"PAIR.json")["build"];views=p.views()
    cap=get(HERE/"CAPACITY.json");w22=HERE.with_name("2026-12-05-npu-buffer-ownership")
    pop=get(w22/"PAIR.json")["build"];start=pop["target"];pc=0x8405703a
    need(cap["boot"]==sha(HERE/"BOOT.json") and cap["cell"]==0x3e900bc0 and start<=pc<start+pop["bytes"],"Wrong limit evidence")
    for side in ("parent","child"):
        code=views[side][0];body=code[start-p.BASE:start-p.BASE+pop["bytes"]]
        need(digest(body)==pop["body_sha256"],"Startup allocator changed")
        word=int.from_bytes(body[pc-start:pc-start+4],"little");offset=(word-(1<<32) if word>>31 else word)>>20
        need((word&127,(word>>12)&7,(word>>7)&31,(word>>15)&31,offset)==(3,2,11,15,-0x7e8),"Not lw a1,-0x7e8(a5)")
        need(cap["cohorts"][side]["reads"]==[dict(pc=pc,hart=0,value=0x7000,count=2048)],"Wrong observed capacity reads")
    limit=dict(w22_pair=sha(w22/"PAIR.json"),capacity=sha(HERE/"CAPACITY.json"),body_sha256=pop["body_sha256"],
               symbol="w19_rx_id_pop_4c16",pc=pc,word=word,width=4,displacement=offset)
    small,sm=fill("small",0x4000);reg,rm=fill("regular",0x7000);zero,zm=fill("zero",0x7000)
    sync=[]
    for label,sel in (("secondary-pop",28),("secondary-put",29),("regular-pop",19),("regular-put",20)):
        sync.extend([["store",label+"-selector",4,sel],["store",label+"-companion",4,0]])
    want=sync+[["getter",0x8a,0x84004eca],["store","secondary-pointer",4,"8a"],small,
               ["store","secondary-consumer",2,0],["store","secondary-producer",2,0],["getter",0x12,0x84004eee],
               ["store","regular-pointer",4,"12"],reg,["resident",0x84004f0a,False],["wait",100,0x84004f16],
               ["resident",0x84004f16,True],zero,["getter",0x1d,0x84004f2c],["store","last-pointer",4,"1d"],
               ["store","regular-consumer",2,0],["store","regular-producer",2,0]]
    rows={};sy=pair["symbols"]
    for side,x in b["initializer"].items():
        code=views[side][0];off=0x84004f12-p.BASE
        need(code[off:off+4]==p.cold.image.jal(0x84004f12,p.DELAY,1),"Wait no longer calls the native delay at its true link")
        need(x["sequence"]==want and x["pointer_publications_match"] and x["rejoin_order"]==["small","regular","zero"],"Different fixed-field or loop chronology")
        need(x["public"]==[["entry",0,p.INIT,0x84000170],["returned",0,0x84000170,0]] and not x["reinit_public_entries"],
             "Wrong cold entry/continuation")
        checks=[]
        for tok,contents in ((small,sm),(reg,rm),(zero,zm)):
            _,name,n,ordered=tok;r=x["loops"][name];pcs=r["store_pcs"]
            need(r["all_registers_matched"] and r["halfwords"]==n and r["contents"]==contents and r["ordered"]==ordered and len(pcs)==1,"Unproved table")
            pc=pcs[0];word=int.from_bytes(views[side][0][pc-p.BASE:pc-p.BASE+4],"little")
            need(word&0x707f==0x1023,"Store width is not a decoded SH")
            if side=="child":
                s=sy["w26_zero_fill" if name=="zero" else "w26_index_fill"];need(s["pc"]<=pc<s["pc"]+s["bytes"],"Wrong source store")
            else:need(pc==p.LOOPS[name][0],"Different original store")
            checks.append(dict(table=name,halfwords=n,ordered=ordered,contents=contents,store_pc=pc,store_width=2))
        rows[side]=checks
    return dict(boot=sha(HERE/"BOOT.json"),pair=sha(HERE/"PAIR.json"),cohorts=rows,fixed_field_stores=15,table_stores=0x4000+2*0x7000,
                combined_stores=15+0x4000+2*0x7000,getters=[0x8a,0x12,0x1d],wait_calls=1,full_register_rejoins=3,
                same_observed_chronology=True,capacity_load=limit,physical=False)


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--write",action="store_true");a=ap.parse_args()
    r=verify();s=json.dumps(r,sort_keys=True,indent=2)+"\n";out=HERE/"BOOT_EFFECTS.json"
    if a.write:out.write_text(s)
    else:need(s==out.read_text(),"Different boot effects")
    print(r["combined_stores"],"ordered initializer stores verified per cold run")

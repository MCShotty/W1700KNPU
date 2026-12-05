"""Cross-check exact disassembly, prior RX fences and independent production/loader results."""
import argparse
import importlib.util
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import pool_pair as p
from pool_pair import HERE,W25,BASE,get,sha,need,digest
import return_loader as loader


def linked(bundle):
    rec=get(HERE/"PAIR.json")["build"];found={}
    for row in get(bundle)["records"]:
        if row["operation"]!="analyze_function" or row["provider"]["id"]!="ghidra" or row["subject"]["identity"]["sha256"]!=rec["elf"]:continue
        n=row["normalized_result"];proc=n["procedure"];name=proc["name"]
        if name not in rec["symbols"]:continue
        sym=rec["symbols"][name];asm=n["assembly"]
        need(proc["body"]["contains_entry"] and (int(proc["address"],16),proc["body"]["total_bytes"])==(sym["pc"],sym["bytes"]),"Wrong actual function range")
        if name.endswith("_route"):
            key=name.split("_")[1];want=p.LOOPS[key][1]
            need(asm[-1].endswith("j "+hex(want)) and sum(": jal ra," in ins for ins in asm)==1,"Wrong actual call/rejoin")
        else:
            need(sum(": sh " in ins for ins in asm)==1 and asm[-1].endswith("ret"),"C loop is not a halfword-store leaf")
        found[name]=dict(**sym,evidence_id=row["evidence_id"],assembly=digest("\n".join(asm).encode()),pseudocode=digest(n["pseudocode"].encode()))
    need(set(found)==set(rec["symbols"]),"Missing linked Ghidra procedures")
    return dict(pair=sha(HERE/"PAIR.json"),elf=rec["elf"],ghidra=found,physical=False)


def production():
    spec=importlib.util.spec_from_file_location("_w26_production",W25/"evidence.py");m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    r=m.production();need(r==get(W25/"PRODUCTION.json"),"Independent production comparison changed")
    return dict(previous=sha(W25/"PRODUCTION.json"),raw=r["raw"],lock=r["lock"],components=r["component_count"],linked_tests=r["linked_image_tests"],
                production_selected=False,physical=False)


def ordering():
    w24=p.prev.W24;b=get(w24/"ORDERING.json");pc,hook=b["entry"],b["hook"]
    fw=(0x0ff0000f).to_bytes(4,"little");body=bytes.fromhex("a247")+fw+bytes.fromhex("1cc0")+fw+p.cold.image.jal(pc+12,hook+4,0)
    put=get(W25/"PAIR.json")["build"]["sections"];views=p.views();data={}
    for k,(code,live) in views.items():
        need(code[pc-BASE:pc-BASE+16]==body and code[hook-BASE:hook-BASE+4]==p.cold.image.jal(hook,pc,0),"Selected ordering fix was not copied")
        if k!="selected":
            for s in put.values():
                i=s["pc"]-BASE;need(digest(code[i:i+s["bytes"]])==s["sha256"],"W25 regular ID return changed")
        data[k]=dict(code=digest(code),runtime_data=digest(live),fence_body=digest(body))
    return dict(pair=sha(HERE/"PAIR.json"),previous=sha(W25/"ORDERING.json"),cohorts=data,first_fence=b["first_fence"],
                second_fence=b["second_fence"],owner_store=b["owner_store"],physical=False)


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("name",choices=("linked","production","ordering","loader"));ap.add_argument("--bundle",type=Path)
    ap.add_argument("--export",type=Path);ap.add_argument("--write",action="store_true");a=ap.parse_args()
    need(a.export is None or a.name=="loader","Only loader capture supports export")
    if a.name=="linked":need(a.bundle,"Need Ghidra bundle");r=linked(a.bundle)
    elif a.name=="loader":
        with TemporaryDirectory(dir="/dev/shm") as t,patch.multiple(loader,HERE=HERE,W24=W25,CACHE=p.CACHE):
            r=loader.replay(a.export or Path(t)/"snapshots")
    else:r={"production":production,"ordering":ordering}[a.name]()
    s=json.dumps(r,sort_keys=True,indent=2)+"\n";out=HERE/(a.name.upper()+".json")
    if a.write:out.write_text(s)
    else:need(out.read_text()==s,"Different "+a.name+" evidence")
    print(a.name,"verified")

"""Bind the measured return to its disassembly, original RX-ordering code and independent selected build."""
import argparse
import importlib.util
import json
from pathlib import Path

import return_pair as p
from return_pair import HERE,W24,sha,digest,get,need


def linked(bundle):
    b=get(HERE/"PAIR.json")["build"];ops={}
    for r in get(bundle)["records"]:
        if r["operation"]=="analyze_function" and r["provider"]["id"]=="ghidra" and r["subject"]["identity"]["sha256"]==b["elf"]:
            n=r["normalized_result"];proc=n["procedure"];ops[proc["name"]]=(r,n,proc)
    out={}
    for symbol,section in (("w25_after_acquire",".return_hook"),("w25_select",".return_select"),("w25_put_owned",".return_text")):
        r,n,proc=ops[symbol];s=b["sections"][section]
        need(proc["body"]["contains_entry"] and (int(proc["address"],16),proc["body"]["total_bytes"])==(s["pc"],s["bytes"]),"Wrong Ghidra extent")
        if symbol=="w25_after_acquire":need(n["assembly"]==["0x84004baa: j 0x84058c00"],"Wrong post-acquire hook")
        if symbol=="w25_select":
            need(n["assembly"]==["0x84058c00: bne a0, zero, 0x84058c10","0x84058c04: mv a0, s0","0x84058c08: jal ra, 0x84058c18",
                                 "0x84058c0c: j 0x84004c04","0x84058c10: lhu a3, 0x7ec, gp","0x84058c14: j 0x84004bae"],"Wrong selector")
        out[symbol]=dict(address=s["pc"],bytes=s["bytes"],section_sha256=s["sha256"],evidence_id=r["evidence_id"],
                         assembly=digest("\n".join(n["assembly"]).encode()),pseudocode=digest(n["pseudocode"].encode()))
    return dict(pair=sha(HERE/"PAIR.json"),elf=b["elf"],ghidra=out,physical=False)


def ordering():
    before=get(W24/"ORDERING.json");r=get(HERE/"PAIR.json")["build"];images=p.views();result={}
    addr=before["entry"];site=before["hook"];first=(0x0ff0000f).to_bytes(4,"little")
    expected=bytes.fromhex("a247")+first+bytes.fromhex("1cc0")+first+p.cold.image.jal(addr+12,site+4,0)
    old=p.outer.views()["child"][0];f=get(W24/"PAIR.json")["build"]["sections"]
    for name,(code,data) in images.items():
        need(code[addr-p.BASE:addr-p.BASE+16]==expected and code[site-p.BASE:site-p.BASE+4]==p.cold.image.jal(site,addr,0),
             "Missing original RX producer ordering in published code")
        if name!="selected":
            for s in f.values():
                i=s["pc"]-p.BASE;n=s["bytes"]
                need(code[i:i+n]==old[i:i+n] and digest(code[i:i+n])==s["sha256"],"Earlier public outer service changed")
        result[name]=dict(code=digest(code),runtime_data=digest(data),fence_body=digest(expected))
    return dict(pair=sha(HERE/"PAIR.json"),prior=sha(W24/"ORDERING.json"),cohorts=result,first_fence=before["first_fence"],
                owner_store=before["owner_store"],second_fence=before["second_fence"],return_body_execution_is_not_fence_execution=True,physical=False)


def production():
    spec=importlib.util.spec_from_file_location("_w25_earlier_evidence",W24/"evidence.py");m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    row=m.production();need(row==get(W24/"PRODUCTION.json"),"Independent production rebuild changed")
    return dict(previous=sha(W24/"PRODUCTION.json"),component_count=row["components"],linked_image_tests=row["linked_tests"],lock=row["lock"],
                raw=row["raw"],production_selected=False,physical=False)


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("name",choices=("linked","ordering","production"));ap.add_argument("--bundle",type=Path)
    ap.add_argument("--write",action="store_true");a=ap.parse_args()
    if a.name=="linked":need(a.bundle,"Original Ghidra bundle is required");r=linked(a.bundle)
    else:r={"ordering":ordering,"production":production}[a.name]()
    s=json.dumps(r,sort_keys=True,indent=2)+"\n";out=HERE/(a.name.upper()+".json")
    if a.write:out.write_text(s)
    else:need(s==out.read_text(),"Independent evidence differs")
    print(a.name,"verified")

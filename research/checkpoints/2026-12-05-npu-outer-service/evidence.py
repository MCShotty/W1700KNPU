"""Independent disassembly and reproducible production evidence for the actual W24 ELF."""
import argparse
import importlib.util
import json
from pathlib import Path

import outer_pair as p
from outer_pair import HERE,W23,sha,digest,get,need


def linked(bundle):
    pair=get(HERE/"PAIR.json")["build"];only={}
    for row in get(bundle)["records"]:
        if row["operation"]=="analyze_function" and row["provider"]["id"]=="ghidra" and row["subject"]["identity"]["sha256"]==pair["elf"]:
            n=row["normalized_result"];proc=n["procedure"];only[proc["name"]]=(row,n,proc)
    bound={}
    for name,section in (("w24_public_rx",".outer_entry"),("w24_dispatch",".outer_dispatch"),("w24_rx_service",".outer_text")):
        row,n,pr=only[name];s=pair["sections"][section]
        need(pr["body"]["contains_entry"] and (int(pr["address"],16),pr["body"]["total_bytes"])==(s["pc"],s["bytes"]),"Ghidra extent differs")
        if name=="w24_public_rx":need(n["assembly"]==["0x84009da4: j 0x84058800"],"Wrong public path")
        if name=="w24_dispatch":
            need(n["assembly"]==["0x84058800: sltiu a4, a0, 0x2","0x84058804: beq a4, zero, 0x8405880c",
                                 "0x84058808: j 0x84058814","0x8405880c: slli a4, a0, 0x2","0x84058810: j 0x84009da8"],
                 "Different selector or displaced native instruction")
        bound[name]=dict(pc=s["pc"],bytes=s["bytes"],section_sha=s["sha256"],evidence_id=row["evidence_id"],
                         assembly=digest("\n".join(n["assembly"]).encode()),pseudocode=digest(n["pseudocode"].encode()))
    return dict(pair=sha(HERE/"PAIR.json"),elf=pair["elf"],ghidra=bound,manifest=pair["manifest"],physical=False)


def production():
    spec=importlib.util.spec_from_file_location("_outer_prior_evidence",W23/"evidence.py")
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    r=m.production();need(r==get(W23/"PRODUCTION.json"),"Changed production comparison")
    return dict(production=sha(W23/"PRODUCTION.json"),raw=r["raw"],lock=r["lock"],components=r["component_count"],
                linked_tests=r["linked_image_tests"],selected_outer=False,physical=False)


def ordering():
    predecessor=HERE.with_name("2026-12-04-rx-order-pair")/"PAIR.json";rec=get(predecessor)
    manifest=get(p.cold.parent.i["RAW"]/"manifest.json")
    hook,=[h for h in manifest["hooks"] if h["symbol"]=="w1700k_rx_publish_owner"]
    section,=[s for s in manifest["sections"] if s["section"]==".rx_publish"]
    need(hook==rec["hook"] and section==rec["section"],"Changed selected RX publication owner")
    pc,site=hook["target"],hook["site"];fence=(0x0ff0000f).to_bytes(4,"little")
    expected=bytes.fromhex("a247")+fence+bytes.fromhex("1cc0")+fence+p.cold.image.jal(pc+12,site+4,0)
    need(digest(expected)==section["sha256"],"Unexpected selected fence, owner store, or return")
    rows={}
    for label,(code,data) in p.views().items():
        off=site-p.BASE;start=pc-p.BASE
        need(code[off:off+4]==bytes.fromhex(hook["after"])==p.cold.image.jal(site,pc,0) and
             code[start:start+16]==expected,"Ordering fix absent from a checked-loader CODE window")
        rows[label]=dict(code=digest(code),runtime_data=digest(data),body=digest(code[start:start+16]))
    return dict(pair=sha(HERE/"PAIR.json"),original_qualification=sha(predecessor),source=rec["production_sources"],
                cohorts=rows,hook=site,entry=pc,first_fence=pc+2,owner_store=pc+6,second_fence=pc+8,rejoin=site+4,
                scope="Byte identity in copied CODE, not an instruction witness from the separate W24 outer-service tests.",physical=False)


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("what",choices=("production","linked","ordering"));ap.add_argument("--bundle",type=Path)
    ap.add_argument("--write",action="store_true");a=ap.parse_args()
    if a.what=="linked":need(a.bundle,"Need the Ghidra evidence for this ELF");r=linked(a.bundle)
    else:r={"production":production,"ordering":ordering}[a.what]()
    s=json.dumps(r,sort_keys=True,indent=2)+"\n";out=HERE/(a.what.upper()+".json")
    if a.write:out.write_text(s)
    else:need(out.read_text()==s,"Independent evidence changed")
    print(a.what,"matched")

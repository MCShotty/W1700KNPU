"""Assemble the two independently reconstructed reference functions at their original VMAs."""
import argparse
import json
from pathlib import Path
from shutil import copyfile
from tempfile import TemporaryDirectory
from unittest.mock import patch
from elftools.elf.elffile import ELFFile
import pool_pair as p
from pool_pair import HERE,BASE,CACHE,get,need,sha,digest


def assemble(dest,role,name,start,end):
    dest.mkdir();src=role/(name+"_reference.S");ld=(role if name=="boot" else HERE)/(name+"_reference.ld");copyfile(ld,dest/"ref.ld")
    flags=["clang","--target=riscv32","-march=rv32imac","-mabi=ilp32","-mno-relax"]
    with patch.object(p.prior,"FW",role):
        p.prior.sandbox(dest,[*flags,"-c","/buffer/"+src.name,"-o","unit.o"])
        p.prior.sandbox(dest,[*flags,"-nostdlib","--ld-path=/linker/ld.lld","-Wl,--no-relax,--no-undefined,--build-id=none,-z,max-page-size=4096,-T,/out/ref.ld",
                              "unit.o","-o","ref.elf"])
    f=dest/"ref.elf"
    with f.open("rb") as fd:
        e=ELFFile(fd);sec,=[s for s in e.iter_sections() if s["sh_flags"]&2 and s["sh_size"]]
        need((e.elfclass,e["e_machine"],e["e_entry"],sec.name,sec["sh_addr"],sec["sh_size"],sec["sh_flags"])==
             (32,"EM_RISCV",start,".text."+name+"_reference",start,end-start,6),"Incorrect reference extent")
        return sec.data(),sha(f),sha(src),sha(ld)


def run(export=False):
    rows={};views=p.views()
    with TemporaryDirectory(dir="/dev/shm") as tmp:
        t=Path(tmp)
        for name,num,lo,hi,ks in (("reinit",2,p.RESET,p.INIT,("reset",)),("boot",3,p.INIT,0x84004f4a,("small","regular","zero"))):
            role,=(HERE/"workers").glob(f"{num:02d}-*")
            body,elf,src,ld=assemble(t/(name+"-a"),role,name,lo,hi)
            need((body,elf,src,ld)==assemble(t/(name+"-b"),role,name,lo,hi),"Nonrepeatable reference assembly")
            need(all(v[0][lo-BASE:hi-BASE]==body for v in (views["selected"],views["parent"])),"Mismatch against native "+name)
            reconstructed=bytearray(body);sym=get(HERE/"PAIR.json")["build"]["symbols"]
            for k in ks:
                site=p.LOOPS[k][0];reconstructed[site-lo:site-lo+4]=p.cold.image.jal(site,sym["w26_"+k+"_route"]["pc"],0)
            need(reconstructed==views["child"][0][lo-BASE:hi-BASE],"Unexpected material change to original "+name)
            rows[name]=dict(pc=lo,end=hi,bytes=len(body),original=digest(body),candidate=digest(reconstructed),elf=elf,source=src,linker=ld,
                            retained_bytes=len(body)-4*len(ks),hook_words=len(ks))
            if export:
                dst=CACHE/(name+"-reference.elf");need(not dst.exists() or sha(dst)==elf,"Would overwrite another reference")
                if not dst.exists():copyfile(t/(name+"-a")/"ref.elf",dst)
    return dict(pair=sha(HERE/"PAIR.json"),references=rows,physical=False)


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--write",action="store_true");ap.add_argument("--export",action="store_true");a=ap.parse_args()
    r=run(a.export);s=json.dumps(r,sort_keys=True,indent=2)+"\n";out=HERE/"SOURCE.json"
    if a.write:out.write_text(s)
    else:need(s==out.read_text(),"Reference assembly differs")
    print("Both complete public functions reproduced exactly:",{k:v["bytes"] for k,v in r["references"].items()})

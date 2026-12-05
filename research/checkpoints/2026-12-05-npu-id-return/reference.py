"""Assemble the independently reconstructed native function; compare complete executable bytes."""
import argparse
import json
from pathlib import Path
from shutil import copyfile
from tempfile import TemporaryDirectory
from unittest.mock import patch
from elftools.elf.elffile import ELFFile
import return_pair as p
from return_pair import BASE,HERE,CACHE,prior,sha,digest,need,get


def compile_reference(out):
    out.mkdir();role=HERE/"workers/06-stationary-source";copyfile(HERE/"reference.ld",out/"reference.ld")
    opts=["clang","--target=riscv32","-march=rv32imac","-mabi=ilp32","-mno-relax"]
    with patch.object(prior,"FW",role):
        prior.sandbox(out,[*opts,"-c","/buffer/put_reference.S","-o","reference.o"])
        prior.sandbox(out,[*opts,"-nostdlib","--ld-path=/linker/ld.lld","-Wl,--no-relax,--no-undefined,--build-id=none,-T,/out/reference.ld",
                           "reference.o","-o","reference.elf"])
    f=out/"reference.elf"
    with f.open("rb") as fd:
        e=ELFFile(fd);s,=[x for x in e.iter_sections() if x["sh_flags"]&2 and x["sh_size"]]
        need((e.elfclass,e["e_machine"],e["e_entry"],s.name,s["sh_addr"],s["sh_size"],s["sh_flags"])==
             (32,"EM_RISCV",p.PUBLIC,".text.put_reference",p.PUBLIC,128,6),"Different original function layout")
        return s.data(),sha(f)


def run(export=None):
    with TemporaryDirectory(dir="/dev/shm") as work:
        t=Path(work);raw,elf=compile_reference(t/"one");need((raw,elf)==compile_reference(t/"two"),"Nonreproducible stationary assembly")
        images=p.views();i=p.PUBLIC-BASE
        for key in ("selected","parent"):need(images[key][0][i:i+128]==raw,"Original public put byte mismatch: "+key)
        child=images["child"][0][i:i+128];cut=p.SITE-p.PUBLIC
        need(child[:cut]==raw[:cut] and child[cut+4:]==raw[cut+4:] and child[cut:cut+4]==p.cold.image.jal(p.SITE,p.SELECT,0),
             "Experimental image did not retain all other original put bytes")
        if export:
            need(not export.exists() and export.parent==CACHE,"Export only once into the private checked-loader cache")
            copyfile(t/"one/reference.elf",export)
    return dict(pair=sha(HERE/"PAIR.json"),source=sha(HERE/"workers/06-stationary-source/put_reference.S"),linker=sha(HERE/"reference.ld"),
                elf=elf,address=p.PUBLIC,bytes=len(raw),original=digest(raw),candidate=digest(child),retained_bytes=124,
                changed_instruction=p.SITE,physical=False)


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--export",type=Path);ap.add_argument("--write",action="store_true");a=ap.parse_args()
    r=run(a.export);s=json.dumps(r,sort_keys=True,indent=2)+"\n";out=HERE/"REFERENCE.json"
    if a.write:out.write_text(s)
    else:need(out.read_text()==s,"Different stationary reference")
    print("Verified all 128 original bytes; experimental put retains 124 around the one 4-byte hook")

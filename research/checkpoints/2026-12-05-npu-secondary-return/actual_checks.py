"""Apply the twelve direct API reviewers to measured inputs in separate sandboxes."""
import argparse
import json
from worker_checks import invoke
from secondary_pair import HERE,need,sha
PRE="""
import hashlib,json,os
from pathlib import Path
read=lambda n:Path(os.environ[n]).read_bytes()
"""
BASIC={
1:"""
import image_contract as m
r=m.validate(read('W27_ELF'),read('W27_PARENT_CODE'),read('W27_CHILD_CODE'))
assert r['different_code_bytes']==82 and len(r['sections'])==3
""",
2:"""
import stationary as m
b=m.body_from_elf(read('W27_REFERENCE_ELF'));m.verify_body(b)
assert b==m.body_from_parent(read('W27_PARENT_CODE')) and len(b)==114
child=read('W27_CHILD_CODE')[0x4d0e:0x4d80];i=0x4d22-0x4d0e
assert b[:i]==child[:i] and b[i+4:]==child[i+4:] and b[i:i+4]!=child[i:i+4]
r=dict(bytes=len(b),outside_replacement_word=110,native_sha256=hashlib.sha256(b).hexdigest())
"""}
END="""
assert isinstance(r,dict) and r
data=json.dumps(r,sort_keys=True,separators=(',',':')).encode()
assert len(data)<=65536
print(json.dumps(dict(sha256=hashlib.sha256(data).hexdigest(),fields=sorted(r),bytes=len(data),
                       measured={k:v for k,v in r.items() if k not in ('schema','scope') and type(v) in (bool,int)})))
"""


def run(nums):
    rows={}
    for n in nums:
        role,=(HERE/"workers").glob(f"{n:02d}-*")
        rows[role.name]=invoke(n,PRE+BASIC.get(n,"import actual\nr=actual.check()\n")+END)
        print(role.name,rows[role.name]["sha256"][:12],rows[role.name]["measured"],flush=True)
    return dict(pair=sha(HERE/"PAIR.json"),workers=sha(HERE/"WORKERS.json"),history=sha(HERE/"HISTORIES.json"),checks=rows,physical=False)


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--only",type=int,nargs="+");ap.add_argument("--write",action="store_true");a=ap.parse_args()
    r=run(a.only or range(1,13))
    if a.only:need(not a.write,"Cannot publish partial checks")
    else:
        s=json.dumps(r,sort_keys=True,indent=2)+"\n";out=HERE/"CHECKS.json"
        if a.write:out.write_text(s)
        else:need(out.read_text()==s,"Actual worker results changed")
